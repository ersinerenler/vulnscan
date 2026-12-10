#!/usr/bin/env python3
"""
vulnscan - web uygulaması sızma testleri için bulgu tespit ve doğrulama aracı.

Modüller:
  js       Güncel olmayan / zafiyetli JavaScript kütüphaneleri (Retire.js imzaları,
           isteğe bağlı headless Chromium ile çalışma anı doğrulaması)
  headers  HTTP güvenlik başlıkları ve ilgili yapılandırmalar (HSTS, CSP, çerez
           bayrakları, CORS, sürüm ifşası ...)

Modül -m ile seçilir. -m verilmez ve terminal etkileşimliyse menü açılır;
etkileşimli değilse tüm modüller çalışır.
"""

import argparse
import datetime as dt
import html
import json
import re
import sys

try:
    import requests  # noqa: F401
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    sys.exit("[!] 'requests' gerekli: sudo apt install python3-requests")

from modules import headers, jslibs
from modules.common import CSS, UA, VERSION, build_session, log

MODULES = {"js": jslibs, "headers": headers}
ORDER = ["js", "headers"]


def choose_modules(args):
    if args.modules:
        names = [m.strip().lower() for m in args.modules.split(",") if m.strip()]
        if "all" in names:
            return list(ORDER)
        bad = [m for m in names if m not in MODULES]
        if bad:
            sys.exit(f"[!] Bilinmeyen modül: {', '.join(bad)} (geçerli: js, headers, all)")
        return [m for m in ORDER if m in names]
    if args.js and not (args.url or args.list):
        return ["js"]
    if not sys.stdin.isatty():
        return list(ORDER)
    print("\nTarama modülü seçin:\n"
          "  1) JavaScript kütüphane zafiyetleri (js)\n"
          "  2) HTTP güvenlik başlıkları (headers)\n"
          "  3) Hepsi", file=sys.stderr)
    while True:
        try:
            ans = input("Seçim [3]: ").strip() or "3"
        except EOFError:
            ans = "3"
        if ans in ("1", "2", "3"):
            return {"1": ["js"], "2": ["headers"], "3": list(ORDER)}[ans]
        print("1, 2 veya 3 girin.", file=sys.stderr)


def write_html(path, mods, results, meta):
    e = html.escape
    targets = meta["targets"]
    head = "".join(f"<th>{e(MODULES[m].TITLE)}</th>" for m in mods)
    rows = []
    for i, t in enumerate(targets, 1):
        cells = ""
        for m in mods:
            r = next((x for x in results[m] if x["target"] == t), None)
            cells += f"<td>{MODULES[m].target_cell(r) if r else '-'}</td>"
        rows.append(f"<tr><td>{i}</td><td><code>{e(t)}</code></td>{cells}</tr>")
    summary = ""
    if "js" in mods:
        s = jslibs.stats(results["js"])
        summary += (f"<tr><td>JS: taranan sayfa / JS dosyası</td><td>{s['pages']} / {s['js_files']}</td></tr>"
                    f"<tr><td>JS: tarayıcı doğrulaması</td><td>{'Evet' if meta['browser'] else 'Hayır'}</td></tr>"
                    f"<tr><td>JS: güncel olmayan kütüphane</td><td>{s['findings']} (kesin: {s['confirmed']}, "
                    f"zafiyetli: {s['vulnerable']})</td></tr>")
    if "headers" in mods:
        s = headers.stats(results["headers"])
        summary += (f"<tr><td>Header bulguları</td><td>{s['findings']} (yüksek {s['high']}, orta {s['medium']}, "
                    f"düşük {s['low']}, bilgi {s['info']})</td></tr>")
    nav = " · ".join(f"<a href='#mod-{m}'>{e(MODULES[m].TITLE)}</a>" for m in mods)
    doc = f"""<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>vulnscan raporu</title><style>{CSS}</style></head><body>
<h1>Web Uygulaması Tarama Raporu</h1>
<p class="muted">vulnscan {VERSION} · {e(meta['date'])} · Modüller: {nav}</p>
<table class="summary">
<tr><td>Hedef sayısı</td><td>{len(targets)}</td></tr>
{summary}
</table>
<h2 class="sec">Hedef bazında özet</h2>
<div class="scroll"><table><tr><th>#</th><th>Hedef</th>{head}</tr>{''.join(rows)}</table></div>
{''.join(MODULES[m].html_section(results[m]) for m in mods)}
</body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def main():
    ap = argparse.ArgumentParser(
        description="Web uygulaması bulgu tespit ve doğrulama aracı (JS kütüphaneleri, HTTP başlıkları)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Örnekler:
  %(prog)s -u https://hedef.com                      # modül menüsü açılır
  %(prog)s -u https://hedef.com -m headers -o rapor
  %(prog)s -l hedefler.txt -m js,headers --browser -o rapor
  %(prog)s -u https://hedef.com/app -m all -c 'SESSION=abc' -x http://127.0.0.1:8080 -k -o rapor
  %(prog)s -j https://hedef.com/static/vendor.js""")
    g = ap.add_argument_group("hedef ve modül")
    g.add_argument("-m", "--modules", help="js, headers veya all (virgülle birden çok). Verilmezse menü açılır")
    g.add_argument("-u", "--url", action="append", default=[], help="Hedef URL (birden çok verilebilir)")
    g.add_argument("-l", "--list", help="Satır başına bir URL içeren dosya (# yorum)")
    g.add_argument("-j", "--js", action="append", default=[], help="Doğrudan analiz edilecek JS URL'i (js modülü)")

    g = ap.add_argument_group("istek ayarları (tüm modüller)")
    g.add_argument("-H", "--header", action="append", help="Ek header ('Ad: Değer')")
    g.add_argument("-c", "--cookie", help="Cookie header değeri")
    g.add_argument("-x", "--proxy", help="Proxy (ör. http://127.0.0.1:8080)")
    g.add_argument("-k", "--insecure", action="store_true", help="TLS sertifika doğrulamasını kapat")
    g.add_argument("-t", "--threads", type=int, default=8)
    g.add_argument("--timeout", type=int, default=20)
    g.add_argument("--user-agent", default=UA)

    g = ap.add_argument_group("js modülü")
    g.add_argument("-d", "--depth", type=int, default=0, help="Aynı host içinde link takip derinliği (vars: 0)")
    g.add_argument("--max-pages", type=int, default=30, help="Hedef başına en fazla sayfa (vars: 30)")
    g.add_argument("-b", "--browser", action="store_true",
                   help="Headless Chromium ile çalışma anı doğrulaması + dinamik JS toplama")
    g.add_argument("--chromium", help="Chromium binary yolu (vars: otomatik)")
    g.add_argument("--db", help="Yerel jsrepository JSON dosyası (offline)")
    g.add_argument("--update-db", action="store_true", help="İmza veritabanını zorla güncelle")
    g.add_argument("--no-latest", action="store_true", help="npm'den son sürüm sorgulama")
    g.add_argument("--only-confirmed", action="store_true", help="Sadece KESİN doğrulanmış bulguları göster")
    g.add_argument("--show-all", action="store_true", help="Güncel kütüphaneleri de listele")

    g = ap.add_argument_group("headers modülü")
    g.add_argument("--min-severity", choices=["info", "low", "medium", "high"], default="info",
                   help="Bu önemin altındaki header bulgularını gösterme (vars: info)")
    g.add_argument("--no-follow", action="store_true", help="Yönlendirmeyi izleme, ilk yanıtı incele")
    g.add_argument("--no-cors", action="store_true", help="CORS testlerini atla")
    g.add_argument("--no-http-check", action="store_true", help="HTTP -> HTTPS yönlendirme testini atla")
    g.add_argument("--no-methods", action="store_true", help="OPTIONS metot testini atla")
    g.add_argument("--cors-origin", default="https://vulnscan-cors-test.example",
                   help="CORS testinde gönderilecek Origin")

    g = ap.add_argument_group("çıktı")
    g.add_argument("-o", "--output", help="Rapor dosya öneki (<önek>.html ve <önek>.json üretir)")
    g.add_argument("--json-out", help="JSON çıktı dosyası")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args()

    targets = list(args.url)
    if args.list:
        with open(args.list, encoding="utf-8") as f:
            targets += [l.strip() for l in f if l.strip() and not l.startswith("#")]
    targets = list(dict.fromkeys(t if re.match(r"^https?://", t) else "https://" + t for t in targets))
    if not targets and not args.js:
        ap.error("En az bir -u, -l veya -j gerekli")

    mods = choose_modules(args)
    if mods == ["headers"] and not targets:
        ap.error("headers modülü için -u veya -l gerekli (-j yalnızca js modülünde kullanılır)")
    log(f"[*] vulnscan {VERSION} · modüller: {', '.join(mods)} · hedef: {len(targets) + len(args.js)}", "b")

    session = build_session(args)
    results = {}
    for m in mods:
        js_targets = args.js if m == "js" else []
        results[m] = MODULES[m].run(args, session, targets, js_targets)

    for m in mods:
        MODULES[m].print_console(results[m])

    all_targets = list(dict.fromkeys(targets + (args.js if "js" in mods else [])))
    meta = {"date": dt.datetime.now().strftime("%Y-%m-%d %H:%M"), "modules": mods,
            "targets": all_targets, "browser": args.browser}
    jpath = args.json_out or (args.output + ".json" if args.output else None)
    if jpath:
        with open(jpath, "w", encoding="utf-8") as f:
            json.dump({"tool": f"vulnscan {VERSION}", **meta,
                       "stats": {m: MODULES[m].stats(results[m]) for m in mods},
                       "results": results}, f, ensure_ascii=False, indent=2)
        log(f"[*] JSON: {jpath}", "b")
    if args.output:
        write_html(args.output + ".html", mods, results, meta)
        log(f"[*] HTML rapor: {args.output}.html", "b")
    sys.exit(max((MODULES[m].exit_level(results[m]) for m in mods), default=0))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\n[!] İptal edildi")

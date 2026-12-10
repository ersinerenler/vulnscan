"""
vulnscan / headers modülü - HTTP güvenlik başlığı ve yapılandırma kontrolleri.

Kontroller: HSTS, HTTP->HTTPS yönlendirme, CSP, clickjacking (X-Frame-Options /
frame-ancestors), X-Content-Type-Options, Referrer-Policy, Permissions-Policy,
sürüm ifşası, çerez bayrakları (Secure/HttpOnly/SameSite), CORS (keyfi ve null
origin), oturumlu yanıtta önbellek, OPTIONS ile riskli metotlar ve eskimiş başlıklar.

Her bulgu kanıt (yanıt başlığı) ve elle doğrulama için curl komutu içerir.
Çerez değerleri kanıtlarda maskelenir.
"""

import concurrent.futures as cf
import html
from urllib.parse import urlsplit, urlunsplit

from .common import C, curl_opts, log

NAME = "headers"
TITLE = "HTTP güvenlik başlıkları"
SEV_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}
SEV_TR = {"high": "YÜKSEK", "medium": "ORTA", "low": "DÜŞÜK", "info": "BİLGİ"}
SEV_COL = {"high": "r", "medium": "y", "low": "b", "info": ""}
OWASP = "https://owasp.org/www-project-secure-headers/"
# Başlığın sonundaki parantezde çerez/başlık adı olan bulgular (gruplamada ad atılır)
VARIABLE_IDS = {"HDR-061", "HDR-070", "HDR-071", "HDR-072", "HDR-073", "HDR-101"}
CORS_REF = "https://portswigger.net/web-security/cors"
SESSION_HINTS = ("sess", "sid", "token", "auth", "jwt", "jsession", "phpsess",
                 "asp.net", "aspxauth", "identity", "login", "remember")
DISCLOSURE_HEADERS = ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator",
                      "X-Runtime", "X-Backend-Server", "X-Server", "X-Version")


# --------------------------------------------------------------------------- #
# Yardımcılar
# --------------------------------------------------------------------------- #
class Headers:
    """Yanıt başlıkları; tekrar eden başlıklar (Set-Cookie, CSP) ayrı ayrı korunur."""

    def __init__(self, resp):
        raw = getattr(resp.raw, "headers", None)
        self._multi = {}
        if raw is not None and hasattr(raw, "getlist"):
            for k in raw.keys():
                self._multi[k.lower()] = raw.getlist(k)
        else:
            for k, v in resp.headers.items():
                self._multi[k.lower()] = [v]

    def get(self, name):
        v = self._multi.get(name.lower())
        return v[0] if v else None

    def get_all(self, name):
        return list(self._multi.get(name.lower(), []))


def parse_csp(values):
    directives = {}
    for value in values:
        for part in value.split(";"):
            tokens = part.strip().split()
            if tokens:
                directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


def parse_set_cookie(value):
    parts = [p.strip() for p in value.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        if k.strip():
            attrs[k.strip().lower()] = v.strip()
    return name, attrs


def mask_cookie(value):
    name, attrs = parse_set_cookie(value)
    flags = "; ".join(f"{k}={v}" if v else k for k, v in attrs.items())
    return f"{name}=***" + (f"; {flags}" if flags else "")


def _hdr_cmd(args, url, header, extra=""):
    """Yanıt başlığını gösteren curl komutu (GET, gövde atılır)."""
    return (f"curl -s {curl_opts(args)}{extra}-D - -o /dev/null '{url}' | grep -i '^{header}'"
            f" || echo '{header} yok'")


# --------------------------------------------------------------------------- #
# Tarama
# --------------------------------------------------------------------------- #
class HeaderScanner:
    def __init__(self, args, session):
        self.args, self.s = args, session
        self.findings = []

    def req(self, url, method="GET", follow=True, extra=None):
        r = self.s.request(method, url, headers=extra or {}, timeout=self.args.timeout,
                           allow_redirects=follow, stream=True)
        h = Headers(r)
        r.close()
        return r, h

    def add(self, target, id_, sev, title, evidence, rec, cmds, ref=OWASP):
        self.findings.append({"target": target, "id": id_, "severity": sev, "title": title,
                              "evidence": evidence, "recommendation": rec, "reference": ref,
                              "verify_cmds": cmds})

    # -- ana kontroller ---------------------------------------------------- #
    def analyze(self, target, url, h):
        a = self.args
        add = lambda *x, **k: self.add(target, *x, **k)  # noqa: E731
        https = urlsplit(url).scheme == "https"

        hsts = h.get("Strict-Transport-Security")
        cmd = [_hdr_cmd(a, url, "strict-transport-security")]
        if https and not hsts:
            add("HDR-001", "medium", "Strict-Transport-Security (HSTS) tanımlı değil", "Başlık yok",
                "Strict-Transport-Security: max-age=31536000; includeSubDomains eklenmeli.", cmd)
        elif https:
            low, max_age = hsts.lower(), 0
            for p in low.split(";"):
                p = p.strip()
                if p.startswith("max-age="):
                    try:
                        max_age = int(p.split("=", 1)[1].strip('"'))
                    except ValueError:
                        pass
            if max_age < 31536000:
                add("HDR-002", "low", "HSTS max-age değeri bir yıldan kısa",
                    f"Strict-Transport-Security: {hsts}", "max-age en az 31536000 (1 yıl) olmalı.", cmd)
            if "includesubdomains" not in low:
                add("HDR-003", "info", "HSTS includeSubDomains içermiyor",
                    f"Strict-Transport-Security: {hsts}",
                    "Alt alan adlarının tamamı HTTPS ise includeSubDomains eklenmeli.", cmd)
        if not https:
            add("HDR-091", "medium", "Uygulama şifresiz HTTP üzerinden yanıt veriyor", f"Son URL: {url}",
                "Uygulama yalnızca HTTPS üzerinden sunulmalı; HTTP istekleri 301 ile HTTPS'e yönlendirilmeli.",
                [f"curl -s {curl_opts(a)}-D - -o /dev/null '{url}' | head -1"])

        # CSP
        csp_values = h.get_all("Content-Security-Policy")
        csp_ro = h.get_all("Content-Security-Policy-Report-Only")
        csp = parse_csp(csp_values)
        cmd = [_hdr_cmd(a, url, "content-security-policy")]
        if not csp_values:
            if csp_ro:
                add("HDR-011", "low", "CSP yalnızca Report-Only modunda",
                    f"Content-Security-Policy-Report-Only: {csp_ro[0][:200]}",
                    "Politika izlendikten sonra Content-Security-Policy olarak uygulanmalı.", cmd)
            else:
                add("HDR-010", "medium", "Content-Security-Policy tanımlı değil", "Başlık yok",
                    "En az default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self' "
                    "içeren bir politika tanımlanmalı.", cmd)
        else:
            ev = "Content-Security-Policy: " + " | ".join(v[:300] for v in csp_values)
            script = csp.get("script-src", csp.get("default-src"))
            if script is None:
                add("HDR-014", "medium", "CSP script kaynaklarını kısıtlamıyor (script-src ve default-src yok)",
                    ev, "script-src veya default-src tanımlanmalı.", cmd)
            else:
                nonce = any(x.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for x in script)
                if "'unsafe-inline'" in script and not nonce:
                    add("HDR-012", "medium", "CSP script kaynaklarında 'unsafe-inline' var", ev,
                        "'unsafe-inline' kaldırılmalı; satır içi kod için nonce veya hash kullanılmalı.", cmd)
                if "'unsafe-eval'" in script:
                    add("HDR-013", "low", "CSP script kaynaklarında 'unsafe-eval' var", ev,
                        "'unsafe-eval' kaldırılmalı; eval/new Function kullanımı kodda giderilmeli.", cmd)
                wide = [x for x in script if x in ("*", "http:", "https:", "data:")]
                if wide:
                    add("HDR-014", "medium", "CSP script kaynakları çok geniş",
                        f"{ev}  (geniş kaynak: {', '.join(wide)})",
                        "Joker karakter, şema ve data: kaynakları kaldırılmalı; yalnızca gerekli alanlar "
                        "listelenmeli.", cmd)
            if csp.get("object-src", csp.get("default-src")) != ["'none'"]:
                add("HDR-015", "low", "CSP object-src 'none' değil", ev, "object-src 'none' eklenmeli.", cmd)
            if "base-uri" not in csp:
                add("HDR-016", "low", "CSP base-uri tanımlı değil", ev,
                    "base-uri 'self' veya 'none' eklenmeli.", cmd)

        # Clickjacking
        xfo = h.get("X-Frame-Options")
        cmd = [_hdr_cmd(a, url, "x-frame-options"), _hdr_cmd(a, url, "content-security-policy")]
        if not xfo and "frame-ancestors" not in csp:
            add("HDR-020", "medium", "Clickjacking koruması yok (X-Frame-Options ve CSP frame-ancestors yok)",
                "İki başlık da yok",
                "Content-Security-Policy: frame-ancestors 'self' ve X-Frame-Options: DENY veya SAMEORIGIN "
                "eklenmeli.", cmd)
        elif xfo and xfo.strip().upper() not in ("DENY", "SAMEORIGIN") and "frame-ancestors" not in csp:
            add("HDR-021", "low", "X-Frame-Options değeri geçersiz veya artık desteklenmiyor",
                f"X-Frame-Options: {xfo}",
                "DENY veya SAMEORIGIN kullanılmalı; izinli kaynaklar CSP frame-ancestors ile verilmeli.", cmd)

        xcto = h.get("X-Content-Type-Options")
        if not xcto or xcto.strip().lower() != "nosniff":
            add("HDR-030", "low", "X-Content-Type-Options: nosniff tanımlı değil",
                f"X-Content-Type-Options: {xcto}" if xcto else "Başlık yok",
                "X-Content-Type-Options: nosniff eklenmeli.", [_hdr_cmd(a, url, "x-content-type-options")])

        rp = h.get("Referrer-Policy")
        cmd = [_hdr_cmd(a, url, "referrer-policy")]
        if not rp:
            add("HDR-040", "info", "Referrer-Policy tanımlı değil", "Başlık yok",
                "Referrer-Policy: strict-origin-when-cross-origin (veya no-referrer) eklenmeli.", cmd)
        elif rp.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
            add("HDR-041", "low", "Referrer-Policy URL'nin tamamını dış sitelere gönderiyor",
                f"Referrer-Policy: {rp}", "strict-origin-when-cross-origin veya no-referrer kullanılmalı.", cmd)

        if not h.get("Permissions-Policy"):
            add("HDR-050", "info", "Permissions-Policy tanımlı değil", "Başlık yok",
                "Kullanılmayan tarayıcı özellikleri kapatılmalı, ör. camera=(), microphone=(), geolocation=().",
                [_hdr_cmd(a, url, "permissions-policy")])

        # Sürüm / teknoloji ifşası
        server = h.get("Server")
        if server and any(c.isdigit() for c in server):
            add("HDR-060", "low", "Server başlığı sürüm bilgisi veriyor", f"Server: {server}",
                "Sunucu yapılandırmasında sürüm bilgisi gizlenmeli (ör. server_tokens off, ServerTokens Prod).",
                [_hdr_cmd(a, url, "server")])
        for name in DISCLOSURE_HEADERS:
            v = h.get(name)
            if v:
                add("HDR-061", "low", f"Teknoloji/sürüm bilgisi veren başlık ({name})", f"{name}: {v}",
                    f"{name} başlığı yanıtlardan kaldırılmalı.", [_hdr_cmd(a, url, name.lower())])

        # Çerezler
        cookies = h.get_all("Set-Cookie")
        cmd = [_hdr_cmd(a, url, "set-cookie")]
        for c in cookies:
            name, attrs = parse_set_cookie(c)
            ev = f"Set-Cookie: {mask_cookie(c)}"
            sess = any(x in name.lower() for x in SESSION_HINTS)
            if https and "secure" not in attrs:
                add("HDR-070", "medium" if sess else "low", f"Çerezde Secure bayrağı yok ({name})", ev,
                    "Çerez Secure bayrağıyla gönderilmeli.", cmd)
            if "httponly" not in attrs:
                add("HDR-071", "medium" if sess else "info", f"Çerezde HttpOnly bayrağı yok ({name})", ev,
                    "JavaScript'in okuması gerekmiyorsa HttpOnly eklenmeli.", cmd)
            ss = attrs.get("samesite", "").lower()
            if not ss:
                add("HDR-072", "low" if sess else "info", f"Çerezde SameSite tanımlı değil ({name})", ev,
                    "SameSite=Lax veya Strict eklenmeli.", cmd)
            elif ss == "none" and "secure" not in attrs:
                add("HDR-073", "medium", f"SameSite=None olan çerezde Secure yok ({name})", ev,
                    "SameSite=None yalnızca Secure ile kullanılmalı.", cmd)

        # Önbellek
        cc = (h.get("Cache-Control") or "").lower()
        authed = cookies or any(k.lower() in ("cookie", "authorization") for k in self.s.headers)
        if authed and "no-store" not in cc and "private" not in cc:
            add("HDR-110", "low", "Oturumlu yanıtta önbellek kısıtlaması yok",
                f"Cache-Control: {h.get('Cache-Control')}" if h.get("Cache-Control") else "Cache-Control yok",
                "Kişisel veya oturum verisi içeren yanıtlarda Cache-Control: no-store kullanılmalı.",
                [_hdr_cmd(a, url, "cache-control")])

        # Eskimiş başlıklar
        xxp = h.get("X-XSS-Protection")
        if xxp and xxp.strip().startswith("1"):
            add("HDR-100", "info", "X-XSS-Protection etkin (eskimiş, yan etki yaratabilir)",
                f"X-XSS-Protection: {xxp}", "Başlık kaldırılmalı veya 0 yapılmalı; koruma CSP ile sağlanmalı.",
                [_hdr_cmd(a, url, "x-xss-protection")])
        for name in ("Expect-CT", "Public-Key-Pins"):
            if h.get(name):
                add("HDR-101", "info", f"Eskimiş başlık kullanılıyor ({name})", f"{name}: {h.get(name)[:150]}",
                    f"{name} tarayıcılarca artık desteklenmiyor, kaldırılmalı.", [_hdr_cmd(a, url, name.lower())])

    def check_cors(self, target, url):
        a = self.args
        for origin, label in ((a.cors_origin, "keyfi origin"), ("null", "null origin")):
            try:
                _, h = self.req(url, follow=False, extra={"Origin": origin})
            except Exception:
                continue
            acao = (h.get("Access-Control-Allow-Origin") or "").strip()
            acac = (h.get("Access-Control-Allow-Credentials") or "").strip().lower() == "true"
            ev = (f"Origin: {origin} -> Access-Control-Allow-Origin: {acao}; "
                  f"Access-Control-Allow-Credentials: {'true' if acac else 'yok'}")
            cmd = [_hdr_cmd(a, url, "access-control-allow", extra=f"-H 'Origin: {origin}' ")]
            if acao == origin:
                sev = "high" if acac else ("medium" if origin == "null" else "low")
                self.add(target, "HDR-080", sev,
                         f"CORS {label} değerini yansıtıyor" + (" (kimlik bilgisiyle)" if acac else ""), ev,
                         "Access-Control-Allow-Origin yalnızca onaylı alan adları listesinden dönmeli; null ve "
                         "gelen Origin değeri olduğu gibi yansıtılmamalı.", cmd, CORS_REF)
            elif acao == "*" and origin == a.cors_origin:
                self.add(target, "HDR-081", "info", "CORS tüm originlere açık (*)", ev,
                         "Uç nokta herkese açık veri sunmuyorsa izinli alan adları sınırlanmalı.", cmd, CORS_REF)

    def check_http_redirect(self, target):
        p = urlsplit(target)
        if p.scheme != "https" or (p.port and p.port != 443):
            return  # standart dışı portta HTTP karşılığı tahmin edilmez
        http_url = urlunsplit(("http", p.hostname, p.path or "/", p.query, ""))
        try:
            r, h = self.req(http_url, follow=False)
        except Exception:
            return  # 80 kapalı: bulgu yok
        loc = h.get("Location") or ""
        if r.status_code in (301, 302, 303, 307, 308) and loc.lower().startswith("https://"):
            return
        self.add(target, "HDR-090", "medium", "HTTP isteği HTTPS'e yönlendirilmiyor",
                 f"{http_url} -> {r.status_code}" + (f" Location: {loc}" if loc else ""),
                 "80 numaralı porttaki istekler 301 ile HTTPS'e yönlendirilmeli.",
                 [f"curl -s {curl_opts(self.args)}-D - -o /dev/null '{http_url}' | grep -iE '^(HTTP|location)'"])

    def check_methods(self, target, url):
        try:
            _, h = self.req(url, method="OPTIONS", follow=False)
        except Exception:
            return
        allow = (h.get("Allow") or h.get("Access-Control-Allow-Methods") or "").upper()
        methods = [m.strip() for m in allow.split(",")]
        risky = [m for m in ("TRACE", "TRACK", "PUT", "DELETE", "CONNECT") if m in methods]
        if risky:
            self.add(target, "HDR-120", "low" if {"TRACE", "TRACK"} & set(risky) else "info",
                     "OPTIONS yanıtı riskli HTTP metotlarını listeliyor", f"Allow: {allow}",
                     "Kullanılmayan metotlar (özellikle TRACE/TRACK) sunucuda kapatılmalı; PUT/DELETE "
                     "gerçekten gerekliyse yetkilendirme doğrulanmalı.",
                     [f"curl -s {curl_opts(self.args)}-X OPTIONS -D - -o /dev/null '{url}' | grep -i '^allow'"])

    def scan(self, target):
        a = self.args
        res = {"target": target, "host": urlsplit(target).netloc, "final_url": "", "status": None,
               "redirect_chain": [], "error": "", "findings": []}
        try:
            r, h = self.req(target, follow=not a.no_follow)
            res["final_url"], res["status"] = r.url, r.status_code
            res["redirect_chain"] = [f"{x.status_code} {x.url}" for x in r.history] + [f"{r.status_code} {r.url}"]
            log(f"[+] Header [{r.status_code}] {target}" + (f" -> {r.url}" if r.url != target else ""), "c")
            self.analyze(target, r.url, h)
            if not a.no_cors:
                self.check_cors(target, r.url)
            if not a.no_http_check:
                self.check_http_redirect(target)
            if not a.no_methods:
                self.check_methods(target, r.url)
        except Exception as e:
            res["error"] = f"{type(e).__name__}: {e}"
            log(f"[!] {target}: {res['error']}", "r")
        floor = SEV_ORDER[a.min_severity]
        res["findings"] = sorted((f for f in self.findings if SEV_ORDER[f["severity"]] >= floor),
                                 key=lambda f: (-SEV_ORDER[f["severity"]], f["id"]))
        return res


# --------------------------------------------------------------------------- #
# vulnscan modül arayüzü
# --------------------------------------------------------------------------- #
def run(args, session, targets, js_targets):
    log(f"\n[=] Header kontrolü: {len(targets)} hedef", "m")
    with cf.ThreadPoolExecutor(max(1, min(args.threads, len(targets) or 1))) as ex:
        return list(ex.map(lambda t: HeaderScanner(args, session).scan(t), targets))


def _counts(findings):
    c = {k: 0 for k in SEV_ORDER}
    for f in findings:
        c[f["severity"]] += 1
    return c


def stats(results):
    fs = [f for r in results for f in r["findings"]]
    return {"findings": len(fs), **_counts(fs)}


def exit_level(results):
    fs = [f for r in results for f in r["findings"]]
    if any(SEV_ORDER[f["severity"]] >= SEV_ORDER["medium"] for f in fs):
        return 2
    return 1 if any(f["severity"] != "info" for f in fs) else 0


def print_console(results):
    for r in results:
        print(f"\n{C['B']}{C['m']}{'#' * 90}\n  [HEADER] HEDEF: {r['target']}\n{'#' * 90}{C['x']}")
        if r["error"]:
            print(f"{C['r']}[!] Hedefe erişilemedi: {r['error']}{C['x']}")
            continue
        if r["final_url"] != r["target"]:
            print(f"   Son URL: {r['final_url']} [{r['status']}]")
        if not r["findings"]:
            print(f"{C['g']}[✓] Header bulgusu yok.{C['x']}")
        for f in r["findings"]:
            col = C[SEV_COL[f["severity"]]] if SEV_COL[f["severity"]] else ""
            print(f"{col}{C['B']}[{SEV_TR[f['severity']]:<6}]{C['x']} {f['id']} {f['title']}")
            print(f"           {C['b']}{f['evidence'][:160]}{C['x']}")
    print(f"\n{C['B']}{'=' * 90}\n  HEADER ÖZETİ (hedef bazında)\n{'=' * 90}{C['x']}")
    for r in results:
        if r["error"]:
            print(f"{C['r']}{'ERİŞİLEMEDİ':<34}{C['x']}  {r['target']}")
            continue
        c = _counts(r["findings"])
        col = "r" if c["high"] else ("y" if c["medium"] else "g")
        print(f"{C[col]}{c['high']:>2} yüksek {c['medium']:>2} orta {c['low']:>2} düşük {c['info']:>2} bilgi"
              f"{C['x']}  {r['target']}")


def target_cell(r):
    if r["error"]:
        return "<span class='muted'>Erişilemedi</span>"
    c = _counts(r["findings"])
    if not r["findings"]:
        return "<span class='sev none'>Temiz</span>"
    return " ".join(f"<span class='sev {k}'>{SEV_TR[k]} {n}</span>" for k, n in c.items() if n)


def html_section(results):
    e = html.escape
    tidx = {r["target"]: i for i, r in enumerate(results, 1)}

    # Bulgu bazında etkilenen hedefler
    groups = {}
    for r in results:
        for f in r["findings"]:
            title = f["title"].rsplit(" (", 1)[0] if f["id"] in VARIABLE_IDS else f["title"]
            key = (-SEV_ORDER[f["severity"]], f["id"], title)
            g = groups.setdefault(key, {"f": f, "targets": []})
            if r["target"] not in g["targets"]:
                g["targets"].append(r["target"])
    mrows = "".join(
        f"<tr><td><span class='sev {g['f']['severity']}'>{SEV_TR[g['f']['severity']]}</span></td>"
        f"<td>{e(fid)}</td><td>{e(title)}</td><td>{len(g['targets'])}</td>"
        f"<td>{'<br>'.join(f'<a href={chr(39)}#hd-t{tidx[t]}{chr(39)}>{e(t)}</a>' for t in g['targets'])}</td></tr>"
        for (_, fid, title), g in sorted(groups.items()))

    sections = []
    for i, r in enumerate(results, 1):
        if r["error"]:
            body = f"<p class='muted'>Hedefe erişilemedi: {e(r['error'])}</p>"
        elif not r["findings"]:
            body = "<p class='muted'>Header bulgusu tespit edilmedi.</p>"
        else:
            cards = []
            for j, f in enumerate(r["findings"], 1):
                cmds = "".join(f"<pre class='cmd'>{e(c)}</pre>" for c in f["verify_cmds"])
                cards.append(f"""
<section class="card" id="hd-t{i}-f{j}">
  <h3 class="ct">{i}.{j} {e(f['id'])} {e(f['title'])}
    <span class="sev {f['severity']}">{SEV_TR[f['severity']]}</span></h3>
  <dl><dt>Etkilenen hedef</dt><dd><code>{e(r['final_url'] or r['target'])}</code></dd>
      <dt>Öneri</dt><dd>{e(f['recommendation'])}</dd>
      <dt>Referans</dt><dd><a href="{e(f['reference'])}" target=_blank rel=noopener>{e(f['reference'])}</a></dd></dl>
  <h4>Kanıt</h4><pre>{e(f['evidence'])}</pre>
  <h4>Manuel doğrulama</h4>{cmds}
</section>""")
            body = "".join(cards)
        chain = " → ".join(e(x) for x in r["redirect_chain"])
        sections.append(f"""
<section class="target" id="hd-t{i}">
  <h3 class="th">Hedef {i}: {e(r['target'])}</h3>
  <p class="muted">Host: {e(r['host'])}{(' · Yönlendirme: ' + chain) if len(r['redirect_chain']) > 1 else ''}</p>
  {body}
</section>""")
    matrix = ('<div class="scroll"><table><tr><th>Önem</th><th>No</th><th>Bulgu</th><th>Hedef sayısı</th>'
              '<th>Etkilenen hedefler</th></tr>' + mrows + "</table></div>") if mrows else "<p>Bulgu yok.</p>"
    return f"""
<h2 class="mod" id="mod-headers">{e(TITLE)}</h2>
<p class="muted">Bulgular otomatik kontroldür; rapora almadan önce manuel doğrulama komutuyla teyit edilmelidir.
Kanıtlardaki çerez değerleri maskelenmiştir.</p>
<h3 class="sec">Bulgu bazında etkilenen hedefler</h3>
{matrix}
<h3 class="sec">Hedef bazında detaylar</h3>
{"".join(sections)}"""

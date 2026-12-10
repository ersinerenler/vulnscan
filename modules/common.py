"""vulnscan modüllerinin ortak bileşenleri: sürüm, renkler, log, HTTP oturumu, rapor stili."""

import os
import sys

VERSION = "2.0.0"
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"

C = {"r": "\033[91m", "y": "\033[93m", "g": "\033[92m", "b": "\033[94m", "c": "\033[96m",
     "m": "\033[95m", "B": "\033[1m", "x": "\033[0m"}
if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
    C = {k: "" for k in C}


def log(msg, color=""):
    print(f"{C.get(color, '')}{msg}{C['x']}", file=sys.stderr)


def build_session(args):
    """Tüm modüllerin kullandığı istek ayarları (header, cookie, proxy, TLS)."""
    import requests

    class _Session(requests.Session):
        # requests, REQUESTS_CA_BUNDLE gibi ortam değişkenleri varken oturumdaki
        # verify=False değerini yok sayar; -k her istekte geçerli olsun diye açıkça veriyoruz.
        def request(self, *a, **k):
            k.setdefault("verify", self.verify)
            return super().request(*a, **k)

    s = _Session()
    s.verify = not args.insecure
    s.headers["User-Agent"] = args.user_agent
    for h in args.header or []:
        k, _, v = h.partition(":")
        s.headers[k.strip()] = v.strip()
    if args.cookie:
        s.headers["Cookie"] = args.cookie
    if args.proxy:
        s.proxies = {"http": args.proxy, "https": args.proxy}
    return s


def curl_opts(args):
    """Doğrulama komutlarına eklenecek curl seçenekleri (oturum bilgisi eklenmez)."""
    return ("-k " if args.insecure else "") + (f"-x {args.proxy} " if args.proxy else "")


CSS = """
:root{--bg:#fff;--fg:#1d2330;--mut:#667;--card:#f6f7f9;--bd:#dde1e7;--code:#eef0f4}
@media (prefers-color-scheme:dark){:root{--bg:#14161b;--fg:#e4e6eb;--mut:#99a;--card:#1d2027;--bd:#30343d;--code:#262a33}}
body{background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif;margin:0 auto;max-width:1150px;padding:24px 16px}
h1{margin:0 0 4px} .muted{color:var(--mut)} code,pre{font-family:ui-monospace,monospace;background:var(--code);border-radius:4px}
code{padding:1px 4px;word-break:break-all} pre{padding:8px;white-space:pre-wrap;word-break:break-all;margin:4px 0}
h2.sec,h3.sec{margin:24px 0 8px;font-size:18px}
h2.mod{margin:40px 0 8px;font-size:22px;padding-bottom:6px;border-bottom:3px solid #1e6fd9}
.target{margin:28px 0} .target>.th{font-size:18px;margin:0 0 4px;padding:8px 12px;border-left:5px solid #1e6fd9;background:var(--card);word-break:break-all}
.card{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:16px;margin:14px 0 14px 16px}
.card .ct{margin:0 0 8px;font-size:17px;display:flex;gap:8px;align-items:center;flex-wrap:wrap} .ver{font-family:monospace}
h4{font-size:14px;margin:14px 0 6px} dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 12px;margin:0} dt{color:var(--mut)} dd{margin:0}
table{border-collapse:collapse;width:100%} th,td{border:1px solid var(--bd);padding:6px;text-align:left;vertical-align:top}
.sev,.conf,.lib{font-size:11px;font-weight:700;padding:2px 8px;border-radius:10px;color:#fff;display:inline-block;margin:1px 0;white-space:nowrap}
.critical{background:#8b1fa9}.high{background:#c62828}.medium{background:#e08600}.low{background:#1e6fd9}.none{background:#2e7d32}.info{background:#7a7a7a}
.KESIN{background:#2e7d32}.OLASI{background:#7a7a7a} .ev{padding-left:18px} .cmd{border-left:3px solid #1e6fd9}
.inner td:nth-child(2),.inner td:nth-child(3){white-space:nowrap} .summary td:first-child{color:var(--mut);width:220px}
a{color:#3b82f6} .scroll{overflow-x:auto} td a{word-break:break-all}
"""

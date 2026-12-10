# vulnscan

Finds and verifies common web application findings during a pentest, with evidence and reproduction commands you can put straight into a report. You pick which checks to run: JavaScript libraries, HTTP security headers, or both.

> The console output and HTML report are in Turkish. vulnscan 2.0 replaces [jsvulnscan](https://github.com/ersinerenler/jsvulnscan); the JavaScript checks are unchanged and now run as the `js` module.

## Modules

| Module | What it checks |
|---|---|
| `js` | Outdated / vulnerable JavaScript libraries. Uses the [Retire.js](https://github.com/RetireJS/retire.js) signature database (SHA1 hashes, file content, file name, URL) and can read the version from the live object in headless Chromium (`--browser`). Compares with the latest npm version and known CVE/GHSA ranges. |
| `headers` | HSTS and HTTP→HTTPS redirect, Content-Security-Policy (missing, report-only, `unsafe-inline`, `unsafe-eval`, wildcard sources, `object-src`, `base-uri`), clickjacking (`X-Frame-Options` / `frame-ancestors`), `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, version disclosure (`Server`, `X-Powered-By` ...), cookie flags (`Secure`, `HttpOnly`, `SameSite`), CORS (arbitrary and `null` origin reflection, with or without credentials), caching of authenticated responses, risky methods in `OPTIONS`, deprecated headers. |

## Choosing modules

```bash
./vulnscan.py -u https://target.example            # interactive menu: 1) js  2) headers  3) all
./vulnscan.py -u https://target.example -m headers
./vulnscan.py -u https://target.example -m js,headers
./vulnscan.py -u https://target.example -m all
```

Without `-m`, vulnscan shows a menu when run in a terminal and runs all modules when it is not (pipes, CI). `-j` targets are JavaScript files and are scanned by the `js` module only.

## Installation

Python 3 with `requests` is enough. Browser mode in the `js` module also needs Chromium and `websocket-client`. All of these ship with Kali Linux.

```bash
sudo apt install python3-requests python3-websocket python3-regex chromium
git clone https://github.com/ersinerenler/vulnscan.git
cd vulnscan
```

## Usage

```bash
# Both modules, HTML + JSON report
./vulnscan.py -u https://target.example -m all -o report

# Many targets, JavaScript checks with runtime verification
./vulnscan.py -l targets.txt -m js --browser -o report

# Authenticated, through Burp
./vulnscan.py -u https://target.example/app -m all -c 'SESSION=...' -H 'Authorization: Bearer ...' \
  -x http://127.0.0.1:8080 -k -o report

# Header checks, only medium and above, analyse the first response (do not follow SSO redirects)
./vulnscan.py -l targets.txt -m headers --min-severity medium --no-follow -o report

# A single JavaScript file
./vulnscan.py -j https://target.example/static/vendor.js
```

### Options

| Option | Description |
|---|---|
| `-m LIST` | `js`, `headers` or `all` (comma-separated). |
| `-u URL` / `-l FILE` / `-j JS_URL` | Targets (each can be repeated; `#` comments in the list file). |
| `-c`, `-H`, `-x`, `-k` | Cookie, extra header, proxy, skip TLS verification (all modules). |
| `-t`, `--timeout`, `--user-agent` | Threads, request timeout, User-Agent. |
| **js** `-d N`, `--max-pages N` | Same-host link depth and page limit per target. |
| **js** `-b`, `--browser` | Runtime verification in headless Chromium and dynamic script collection. |
| **js** `--only-confirmed`, `--show-all` | Only `KESIN` findings / also list up-to-date libraries. |
| **js** `--no-latest`, `--db FILE`, `--update-db` | Offline use and signature database control. |
| **headers** `--min-severity` | `info`, `low`, `medium`, `high`. |
| **headers** `--no-follow` | Analyse the first response instead of following redirects. |
| **headers** `--no-cors`, `--no-http-check`, `--no-methods` | Skip the CORS, HTTP→HTTPS or `OPTIONS` checks. |
| **headers** `--cors-origin` | Origin sent in the CORS test. |
| `-o PREFIX`, `--json-out FILE` | Write `PREFIX.html` and `PREFIX.json`. |

## Report

One HTML report covers all selected modules: a per-target summary, then a section per module with a "finding → affected hosts" table and per-target finding cards (evidence and a manual reproduction command). Cookie values are masked in header evidence; the `-c` and `-H` values you pass are never written to the report.

`js` confidence levels: `KESIN` (confirmed): version read at runtime, matched by SHA1 hash or read from the file content. `OLASI` (likely): version inferred only from the URL or file name; verify manually.

`headers` severities: `YÜKSEK` (high), `ORTA` (medium), `DÜŞÜK` (low), `BİLGİ` (info). They are defaults for a typical web application; adjust them to the context before reporting.

Exit codes: `0` nothing found, `1` findings found, `2` a vulnerable JavaScript library or a medium/high header finding.

## Interpreting results

A matched library version shows that the vulnerable code is **present**, not that a CVE is **exploitable**; assess each CVE's preconditions. Header findings are automated checks: confirm each with the reproduction command, and check whether the page actually needs the protection (for example, `HttpOnly` on a cookie that JavaScript must read, or CORS on a public API).

## Credits

Vulnerability and signature data for the `js` module comes from the [Retire.js](https://github.com/RetireJS/retire.js) repository (Apache-2.0). It is downloaded at runtime, not bundled.

## Disclaimer

Use only against systems you are authorized to test.

## License

[MIT](LICENSE)

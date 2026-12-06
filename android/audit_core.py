"""Logika inti TG MiniApp Audit — dipakai aplikasi Android (Kivy).

Diadaptasi dari audit.py dan validate_initdata.py (alat CLI).
Stdlib + certifi (bundle CA, supaya HTTPS jalan di Android — Python di
Android tidak menemukan CA store sistem, jadi tanpa ini semua HTTPS
gagal "unable to get local issuer certificate").

Aturan pakai: hanya audit Mini App milikmu sendiri, atau yang kamu punya
izin tertulis untuk mengujinya. Audit ini pasif (read-only): hanya membaca
apa yang disajikan publik oleh halaman itu. Alat ini TIDAK mengirim
initData palsu ke server — validate_initdata hanya validasi lokal.
"""

import hashlib
import hmac
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

VERSION = "1.0.1"
UA = "TG-MiniApp-Audit/1.0 (security audit, read-only)"
MAX_SCRIPTS = 10
MAX_JS_BYTES = 1_000_000
TIMEOUT = 15

# Konteks SSL: di Android, Python tidak menemukan CA store sistem, jadi
# semua HTTPS gagal ("unable to get local issuer certificate"). Pakai
# bundle CA dari certifi bila tersedia; kalau tidak, pakai default.
try:
    import certifi
    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except ImportError:  # komputer biasa: pakai CA store sistem
    _SSL_CTX = ssl.create_default_context()

# ---------------------------------------------------------------- pola
BOT_TOKEN_RE = re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")
AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
GENERIC_API_KEY_RE = re.compile(
    r"\b(?:api[_-]?key|apikey|secret|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
    re.IGNORECASE,
)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
SK_RE = re.compile(r"\bsk-[A-Za-z0-9]{16,}\b")
GHP_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")
IMG_SRC_RE = re.compile(r"""<(?:img|script|link|iframe)[^>]+(?:src|href)=["'](http://[^"']+)["']""", re.IGNORECASE)
FETCH_URL_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|delete)|XMLHttpRequest|\.ajax)\s*\(\s*['"`]([^'"`]{3,200})['"`]""",
)
ABS_URL_RE = re.compile(r"""['"`](https?://[A-Za-z0-9._\-/:?#@!$&'()*+,;=%]{8,200})['"`]""")


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []
        self.inline_scripts = []

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            d = dict(attrs)
            if d.get("src"):
                self.scripts.append(d["src"])

    def handle_data(self, data):
        if self.lasttag == "script":
            self.inline_scripts.append(data)


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=TIMEOUT, context=_SSL_CTX) as resp:
        raw = resp.read()
        return resp.status, resp.geturl(), dict(resp.headers), raw


def finding(sev, check, title, detail="", evidence=""):
    return {"severity": sev, "check": check, "title": title,
            "detail": detail, "evidence": evidence[:300]}


def audit(url):
    """Audit satu URL Mini App. Kembalikan dict {target, final_url, status,
    findings} atau {target, error, findings} bila halaman gagal diambil."""
    findings = []
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)

    # 1. HTTPS
    if parsed.scheme != "https":
        findings.append(finding(
            "HIGH", "https", "Mini App tidak memakai HTTPS",
            "Telegram mewajibkan HTTPS untuk Mini App. Halaman http:// bisa "
            "disadap/dimodifikasi di tengah jalan (MITM).",
            url))

    # Ambil halaman
    try:
        status, final_url, headers, raw = fetch(url)
    except urllib.error.HTTPError as e:
        return {"target": url, "error": f"HTTP {e.code} saat mengambil halaman",
                "findings": findings}
    except Exception as e:  # noqa: BLE001 - laporkan apa adanya
        return {"target": url, "error": f"Gagal mengambil halaman: {e}",
                "findings": findings}

    if (parsed.scheme == "https"
            and urllib.parse.urlparse(final_url).scheme != "https"):
        findings.append(finding(
            "HIGH", "https", "Redirect berakhir di HTTP",
            "Halaman awal memakai HTTPS tapi redirect berakhir di HTTP.",
            final_url))

    try:
        html = raw.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        html = ""

    # 2. Security headers
    csp = headers.get("Content-Security-Policy", "")
    xfo = headers.get("X-Frame-Options", "")
    if "frame-ancestors" not in csp and not xfo:
        findings.append(finding(
            "MEDIUM", "headers",
            "Tidak ada frame-ancestors / X-Frame-Options",
            "Halaman Mini App bisa di-embed (clickjacking) oleh situs lain. "
            "Setel Content-Security-Policy: frame-ancestors 'self' "
            "https://web.telegram.org atau X-Frame-Options.",
            f"CSP={csp or '-'} XFO={xfo or '-'}"))
    if not headers.get("Strict-Transport-Security"):
        findings.append(finding(
            "LOW", "headers", "Tidak ada Strict-Transport-Security (HSTS)",
            "Tambahkan HSTS supaya browser selalu memakai HTTPS.", ""))
    if not headers.get("X-Content-Type-Options"):
        findings.append(finding(
            "LOW", "headers", "Tidak ada X-Content-Type-Options: nosniff",
            "Browser bisa menebak tipe konten dan mengeksekusi file yang "
            "seharusnya bukan script.", ""))
    if not headers.get("Referrer-Policy"):
        findings.append(finding(
            "INFO", "headers", "Tidak ada Referrer-Policy",
            "URL lengkap bisa bocor ke pihak ketiga lewat header Referer.", ""))

    # 3. Telegram WebApp
    has_tg = "telegram-web-app.js" in html
    if has_tg:
        findings.append(finding(
            "INFO", "telegram", "Memakai telegram-web-app.js",
            "Ini Mini App Telegram normal.", ""))
    else:
        findings.append(finding(
            "INFO", "telegram",
            "telegram-web-app.js tidak ditemukan di halaman",
            "Mungkin script dimuat dinamis, atau ini bukan Mini App "
            "Telegram (tetap bisa diaudit sebagai web biasa).", ""))

    uses_unsafe = "initDataUnsafe" in html
    uses_initdata = "initData" in html
    if uses_unsafe:
        findings.append(finding(
            "MEDIUM", "telegram",
            "Kode memakai Telegram.WebApp.initDataUnsafe",
            "initDataUnsafe adalah data mentah dari client dan TIDAK BOLEH "
            "dipercaya server tanpa validasi hash. Kalau backend memakai "
            "nilai ini langsung (mis. user.id) tanpa memverifikasi "
            "initData, siapa pun bisa memalsukan identitas. "
            "Validasi harus di server.",
            "initDataUnsafe"))
    if uses_initdata and not uses_unsafe:
        findings.append(finding(
            "INFO", "telegram", "Kode memakai initData",
            "Pastikan server memverifikasi hash initData dengan bot token "
            "dan menolak auth_date yang sudah lebih dari 24 jam.", ""))

    if "sendData" in html:
        findings.append(finding(
            "INFO", "telegram", "Kode memakai WebApp.sendData",
            "Data yang dikirim ke bot lewat sendData juga harus "
            "divalidasi di sisi bot.", ""))

    # Kumpulkan JS: inline + script src (same-origin saja)
    parser = _LinkParser()
    try:
        parser.feed(html)
    except Exception:  # noqa: BLE001
        pass
    js_blobs = list(parser.inline_scripts)
    fetched = 0
    for src in parser.scripts:
        if fetched >= MAX_SCRIPTS:
            break
        full = urllib.parse.urljoin(final_url, src)
        host = urllib.parse.urlparse(full).netloc
        if host != urllib.parse.urlparse(final_url).netloc:
            continue  # script pihak ketiga dicatat terpisah di bawah
        try:
            _, _, _, raw_js = fetch(full)
            js_blobs.append(raw_js[:MAX_JS_BYTES].decode("utf-8", errors="replace"))
            fetched += 1
        except Exception:  # noqa: BLE001
            continue
    js_all = "\n".join(js_blobs)
    haystack = html + "\n" + js_all

    # 4. Bocoran secret
    for m in BOT_TOKEN_RE.finditer(haystack):
        findings.append(finding(
            "HIGH", "secrets", "Token bot Telegram bocor di kode publik",
            "Token bot terlihat di HTML/JS yang disajikan ke semua "
            "pengunjung. Siapa pun bisa mengendalikan bot itu. Cabut token "
            "di @BotFather dan pindahkan ke server.",
            m.group(0)[:12] + "…(disensor)"))
        break
    for name, rx in (("AWS access key", AWS_KEY_RE),
                     ("OpenAI API key", SK_RE),
                     ("GitHub token", GHP_RE),
                     ("private key", PRIVATE_KEY_RE),
                     ("JWT", JWT_RE)):
        if rx.search(haystack):
            findings.append(finding(
                "HIGH" if name in ("AWS access key", "private key") else "MEDIUM",
                "secrets", f"Kemungkinan {name} bocor di kode publik",
                "Credential tidak boleh ada di kode yang dikirim ke browser. "
                "Cabut/rotasi dan pindahkan ke server.",
                name))
    for m in GENERIC_API_KEY_RE.finditer(haystack):
        findings.append(finding(
            "MEDIUM", "secrets",
            "Kemungkinan API key/secret hardcode di kode publik",
            "Periksa apakah nilai ini secret sungguhan; kalau ya, cabut dan "
            "pindahkan ke server.",
            m.group(0)[:60]))
        break

    # 5. Mixed content
    for m in IMG_SRC_RE.finditer(html):
        findings.append(finding(
            "MEDIUM", "mixed-content",
            "Resource http:// dimuat di halaman https://",
            "Resource HTTP bisa dimodifikasi dan merusak keamanan halaman.",
            m.group(1)[:120]))
        break

    # 6. Pola berbahaya
    if re.search(r"\beval\s*\(", js_all):
        findings.append(finding(
            "MEDIUM", "xss-surface", "Kode memakai eval()",
            "eval() mengeksekusi string sebagai kode — permukaan XSS. "
            "Hindari, pakai JSON.parse / fungsi biasa.", "eval("))
    if "document.write" in js_all:
        findings.append(finding(
            "LOW", "xss-surface", "Kode memakai document.write",
            "Rentan XSS dan merusak parsing halaman.", "document.write"))
    if re.search(r"innerHTML\s*=\s*[^;]*(initData|user\.id|location|params)",
                 js_all):
        findings.append(finding(
            "MEDIUM", "xss-surface",
            "innerHTML diisi dari data pengguna/initData",
            "Data dari Telegram (nama user, dsb.) dirender mentah sebagai "
            "HTML — celah XSS kalau ada karakter markup. Pakai textContent.",
            "innerHTML = ...initData..."))

    # 7. Endpoint API yang terlihat (hanya daftar)
    endpoints = set()
    for m in FETCH_URL_RE.finditer(js_all):
        endpoints.add(m.group(1))
    for m in ABS_URL_RE.finditer(js_all):
        u = m.group(1)
        if urllib.parse.urlparse(u).netloc == urllib.parse.urlparse(final_url).netloc:
            endpoints.add(u)
    endpoints = sorted(e for e in endpoints if not e.endswith(".js"))[:20]
    if endpoints:
        findings.append(finding(
            "INFO", "endpoints",
            f"{len(endpoints)} endpoint API terlihat di JS",
            "Daftar ini hanya observasi — endpoint tidak dipanggil oleh "
            "alat ini. Periksa satu per satu apakah butuh autentikasi "
            "dan apakah memvalidasi initData.",
            "; ".join(endpoints)[:280]))

    # 8. Script pihak ketiga
    third = set()
    for src in parser.scripts:
        full = urllib.parse.urljoin(final_url, src)
        host = urllib.parse.urlparse(full).netloc
        if host and host != urllib.parse.urlparse(final_url).netloc:
            third.add(host)
    if third:
        findings.append(finding(
            "INFO", "third-party",
            f"Memuat script dari {len(third)} origin pihak ketiga",
            "Setiap origin pihak ketiga adalah permukaan supply-chain. "
            "Pastikan semuanya memang dibutuhkan.",
            ", ".join(sorted(third))[:280]))

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    findings.sort(key=lambda f: order[f["severity"]])
    return {"target": url, "final_url": final_url, "status": status,
            "findings": findings}


# ------------------------------------------------------- validasi initData
# Algoritme resmi Telegram:
# https://core.telegram.org/bots/webapps#validating-data-received-via-the-mini-app

def parse_init_data(init_data):
    """Kembalikan (fields dict, hash value)."""
    fields = {}
    for pair in init_data.split("&"):
        if "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        fields[urllib.parse.unquote_plus(k)] = urllib.parse.unquote_plus(v)
    return fields, fields.pop("hash", None)


def compute_hash(bot_token, fields):
    """Hitung HMAC yang benar untuk fields (tanpa hash)."""
    lines = [f"{k}={fields[k]}" for k in sorted(fields)]
    data_check_string = "\n".join(lines)
    secret_key = hashlib.sha256(bot_token.encode()).digest()
    return hmac.new(secret_key, data_check_string.encode(),
                    hashlib.sha256).hexdigest()


def validate(bot_token, init_data, max_age=86400):
    """Validasi initData secara lokal. Kembalikan dict hasil."""
    fields, given_hash = parse_init_data(init_data)
    if not given_hash:
        return {"valid": False, "reason": "tidak ada field hash di initData"}
    expected = compute_hash(bot_token, fields)
    ok = hmac.compare_digest(expected, given_hash)
    result = {"valid": ok, "expected_hash": expected, "given_hash": given_hash}
    if not ok:
        result["reason"] = ("hash tidak cocok — initData dipalsukan, "
                            "atau token bot salah")
        return result
    try:
        auth_date = int(fields.get("auth_date", "0"))
        age = int(time.time()) - auth_date
        result["auth_age_seconds"] = age
        if age > max_age:
            result["valid"] = False
            result["reason"] = (f"auth_date sudah {age} detik lalu "
                                f"(batas {max_age} detik) — data basi, tolak")
        elif age < -300:
            result["valid"] = False
            result["reason"] = "auth_date di masa depan — mencurigakan"
    except ValueError:
        result["valid"] = False
        result["reason"] = "auth_date bukan angka"
    return result


def tamper(init_data):
    """Ubah user.id di initData tapi pertahankan hash lama.

    Hasilnya HARUS ditolak oleh backend yang memvalidasi dengan benar.
    Hanya untuk menguji backend milikmu sendiri.
    """
    fields, given_hash = parse_init_data(init_data)
    if "user" not in fields:
        raise ValueError("initData tidak berisi field user")
    try:
        user = json.loads(fields["user"])
    except json.JSONDecodeError:
        raise ValueError("field user bukan JSON yang valid")
    user["id"] = 999999999  # id palsu
    user["username"] = "victim_palsu"
    fields["user"] = json.dumps(user, separators=(",", ":"), ensure_ascii=False)
    parts = [f"{k}={urllib.parse.quote_plus(str(v))}"
             for k, v in fields.items()]
    parts.append(f"hash={given_hash}")
    return "&".join(parts)

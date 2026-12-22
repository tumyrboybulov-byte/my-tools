# language: Python, file verify_clean.py
# Верификация email по токену из tokens.txt (curl_cffi + IMAP).
#
# Флоу:
#   1. tokens.txt -> token | proxy
#   2. POST /auth/verify/resend (Authorization: token) -> 204
#   3. IMAP -> последнее письмо "Verify Email" (age <= 1 мин)
#      -> click.discord.com/ls/click?... -> GET -> discord.com/verify#token=...
#   4. POST /auth/verify (Authorization: token, body {"token": verify_token})
#      -> 200 (капча -> NoneCap -> retry)
#
# Зависимости: pip install curl_cffi requests

import email
import html
import imaplib
import re
import time
from datetime import datetime, timezone
from email.header import decode_header
from email.utils import parsedate_to_datetime
from pathlib import Path

import requests
from curl_cffi import requests as cffi_requests

# ============ НАСТРОЙКИ ============
BASE_DIR = Path(__file__).resolve().parent
ERA_DIR = BASE_DIR.parent
DATA_DIR = ERA_DIR / "Data"
PROFILES_TXT = DATA_DIR / "profiles.txt"
TOKENS_FILE = ERA_DIR / "tokens.txt"

VERIFY_RESEND_URL = "https://discord.com/api/v9/auth/verify/resend"
VERIFY_URL = "https://discord.com/api/v9/auth/verify"

NONECAP_KEY = "nc_live_8pNbSDul4tBkGAUVXzhsjRl-J7DlHs06"
NONECAP_URL = "https://api.nonecap.com/v1/solves"

IMAP_SERVERS = [
    ("imap.firstmail.ltd", 993),
    ("imap.smakmail.com", 993),
]

# ── свежесть письма ──
MAX_AGE_MINUTES = 1.0
MIN_AGE_MINUTES = 0.0
POLL_INTERVAL = 5

IMPERSONATE = "chrome150"
CHROME_MAJOR = "159"
CHROME_VERSION = "159.0.0.0"
TIMEZONE = "Europe/Moscow"
LOCALE = "en-US"
ACCEPT_LANGUAGE = "ru,ru-RU;q=0.9,en-US;q=0.8,en;q=0.7"

XSP_B64 = "eyJvcyI6IldpbmRvd3MiLCJicm93c2VyIjoiQ2hyb21lIiwiZGV2aWNlIjoiIiwiZGV2aWNlX21vZGVsX25hbWUiOiIiLCJzeXN0ZW1fbG9jYWxlIjoicnUiLCJoYXNfY2xpZW50X21vZHMiOmZhbHNlLCJicm93c2VyX3VzZXJfYWdlbnQiOiJNb3ppbGxhLzUuMCAoV2luZG93cyBOVCAxMC4wOyBXaW42NDsgeDY0KSBBcHBsZVdlYktpdC81MzcuMzYgKEtIVE1MLCBsaWtlIEdlY2tvKSBDaHJvbWUvMTU5LjAuMC4wIFNhZmFyaS81MzcuMzYiLCJicm93c2VyX3ZlcnNpb24iOiIxNTkuMC4wLjAiLCJvc19WZXJzaW9uIjoiMTAiLCJyZWZlcnJlciI6Imh0dHBzOi8vZGlzY29yZC5jb20vP2Rpc2NvcmR0b2tlbj1NVFUzTlRZeU1UUXhNelV4T0RRME5qYzJOUS5HUEFRcm8uTkFaekZvMTQ0RDJNOU5NVkg4ZE5VbHRvLW1xNWJFUGxkY1FaSjQiLCJyZWZlcnJpbmdfZG9tYWluIjoiZGlzY29yZC5jb20iLCJyZWZlcnJlcl9jdXJyZW50IjoiIiwicmVmZXJyaW5nX2RvbWFpbl9jdXJyZW50IjoiIiwicmVsZWFzZV9jaGFubmVsIjoic3RhYmxlIiwiY2xpZW50X2J1aWxkX251bWJlciI6Njk4NzAwLCJjbGllbnRfZXZlbnRfc291cmNlIjpudWxsLCJjbGllbnRfbGF1bmNoX2lkIjoiMjM2MDNkMmEtMzhjYS00YjQyLTgxMmUtOTFkYjA4ZTVhN2M3IiwibGF1bmNoX3NpZ25hdHVyZSI6IjE4MmQwYWVkLTAxY2EtNDAyOC05NzM4LWJhMGRhODhkMzY5MiIsImNsaWVudF9oZWFydGJlYXRfc2Vzc2lvbl9pZCI6IjE1YjQ3MzE2LWY4MDgtNDM3MS05MGYyLTVkYzcxY2FmZDY4OCIsImNsaWVudF9hcHBfc3RhdGUiOiJmb2N1c2VkIn0="

COOKIES = {
    "__dcfduid": "d644a210a98611f1b4e9e5dd440dbae6",
    "__sdcfduid": "d644a211a98611f1b4e9e5dd440dbae644ead5ae1fe2b408e2d99d3f3a99bff91195e1b815ca10f0c8f8e453928fd8d9",
    "locale": "en-US",
    "_cfuvid": "NQ64F0j7711Aa0x4O2WrqLpXpNmWBJw8pygMXg6KtE8-1797871076.514654-1.0.1.1-Uc80IQQR6wKGKPZj2r88v2LZ71i6lpkMfm9UcHB_0Bc",
}
# ===================================


def log(*args):
    print(" ".join(str(a) for a in args), flush=True)


def age_minutes(dt) -> float | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    return (now - dt).total_seconds() / 60.0


def load_tokens(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = [p.strip() for p in s.split("|")]
        tok = parts[0]
        proxy = parts[1] if len(parts) > 1 else ""
        if tok:
            out.append({"token": tok, "proxy": proxy})
    return out


def load_profiles_txt(path: Path) -> list[dict]:
    """email/epass/proxy для IMAP (сопоставление по порядку/индексу)."""
    if not path.exists():
        return []
    entries = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^(\d+)email\s*:\s*(.+)$", line, re.I)
        if m:
            entries.setdefault(int(m.group(1)), {})["email"] = m.group(2).strip()
            continue
        m = re.match(r"^(\d+)epass\s*:\s*(.+)$", line, re.I)
        if m:
            entries.setdefault(int(m.group(1)), {})["epass"] = m.group(2).strip()
            continue
        m = re.match(r"^(\d+)proxy\s*:\s*(.+)$", line, re.I)
        if m:
            entries.setdefault(int(m.group(1)), {})["proxy"] = m.group(2).strip()
            continue
    out = []
    for idx in sorted(entries):
        e = entries[idx]
        if e.get("email"):
            out.append({
                "index": idx,
                "email": e["email"],
                "epass": e.get("epass", ""),
                "proxy": e.get("proxy", ""),
            })
    return out


def make_headers(token: str | None = None) -> dict:
    h = {
        "authority": "discord.com",
        "accept": "*/*",
        "accept-encoding": "gzip, deflate, br, zstd",
        "accept-language": ACCEPT_LANGUAGE,
        "content-type": "application/json",
        "origin": "https://discord.com",
        "referer": "https://discord.com/channels/@me",
        "priority": "u=1, i",
        "sec-ch-ua": f'"Google Chrome";v="{CHROME_MAJOR}", "Not/A)Brand";v="8", "Chromium";v="{CHROME_MAJOR}"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{CHROME_VERSION} Safari/537.36",
        "x-debug-options": "bugReporterEnabled",
        "x-discord-locale": LOCALE,
        "x-discord-timezone": TIMEZONE,
        "x-fingerprint": "1584622968779178116.OBZIFGEwdqZN0HT5IkQKPeoAvHs",
        "x-super-properties": XSP_B64,
    }
    if token:
        h["authorization"] = token
    return h


def cookie_header(token: str | None = None) -> str:
    c = dict(COOKIES)
    if token:
        c["discordUserToken"] = token
    return "; ".join(f"{k}={v}" for k, v in c.items())


def solve_nonecap(sitekey: str, rqdata: str | None, proxy: str | None = None) -> str | None:
    body = {"type": "hcaptcha_enterprise", "sitekey": sitekey, "url": "https://discord.com"}
    if rqdata:
        body["rqdata"] = rqdata
    if proxy:
        body["proxy"] = proxy
    headers = {"Authorization": f"Bearer {NONECAP_KEY}", "Content-Type": "application/json"}
    timeout = (15, 90)
    try:
        r = requests.post(f"{NONECAP_URL}?wait=90", headers=headers, json=body, timeout=timeout)
        log(f"[NoneCap] HTTP {r.status_code} body={r.text[:200]}")
        if r.status_code == 202:
            data = r.json()
            solve_id = data.get("id")
            if not solve_id:
                return None
            for _ in range(10):
                time.sleep(3)
                r2 = requests.get(f"{NONECAP_URL}/{solve_id}?wait=90", headers=headers, timeout=timeout)
                if r2.status_code != 200:
                    continue
                d2 = r2.json()
                if d2.get("status") == "solved":
                    return d2.get("token")
                if d2.get("status") in ("failed", "expired", "cancelled"):
                    return None
            return None
        if r.status_code != 200:
            return None
        data = r.json()
        if data.get("status") == "solved":
            return data.get("token")
        if data.get("status") in ("pending", "solving") and data.get("id"):
            solve_id = data["id"]
            for _ in range(10):
                time.sleep(3)
                r2 = requests.get(f"{NONECAP_URL}/{solve_id}?wait=90", headers=headers, timeout=timeout)
                if r2.status_code != 200:
                    continue
                d2 = r2.json()
                if d2.get("status") == "solved":
                    return d2.get("token")
                if d2.get("status") in ("failed", "expired", "cancelled"):
                    return None
            return None
        return None
    except Exception as e:
        log(f"[NoneCap] EXC {type(e).__name__}: {e}")
        return None


def post_with_captcha(url: str, json_body: dict, token: str, proxy: str | None, tag: str, label: str, attempts: int = 5) -> dict | None:
    proxies = {"http": proxy, "https": proxy} if proxy else None
    for attempt in range(1, attempts + 1):
        log(tag, f"[{label}] попытка {attempt}/{attempts}")
        headers = make_headers(token=token)
        headers["cookie"] = cookie_header(token)
        try:
            r = cffi_requests.post(
                url, headers=headers, json=json_body,
                proxies=proxies, impersonate=IMPERSONATE, timeout=30,
            )
        except Exception as e:
            log(tag, f"[✗] {label} exc: {type(e).__name__}: {e}")
            return None
        log(tag, f"[{label}] status={r.status_code}")
        log(tag, f"[{label}] body={r.text[:300]}")
        try:
            data = r.json()
        except Exception:
            data = {}

        if r.status_code in (200, 204):
            return data

        if r.status_code == 400 and data.get("captcha_sitekey"):
            sitekey = data["captcha_sitekey"]
            rqdata = data.get("captcha_rqdata")
            sid = data.get("captcha_session_id")
            rqt = data.get("captcha_rqtoken")
            log(tag, f"[CAPTCHA] sitekey={sitekey}")
            log(tag, "[CAPTCHA] решаю через NoneCap...")
            tok = solve_nonecap(sitekey, rqdata, proxy)
            if not tok:
                log(tag, "[✗] капча не решена")
                time.sleep(2)
                continue
            log(tag, f"[CAPTCHA] token={tok[:40]}...")
            rh = make_headers(token=token)
            rh["cookie"] = cookie_header(token)
            rh["X-Captcha-Key"] = tok
            if sid:
                rh["X-Captcha-Session-Id"] = sid
            if rqt:
                rh["X-Captcha-Rqtoken"] = rqt
            try:
                r2 = cffi_requests.post(
                    url, headers=rh, json=json_body,
                    proxies=proxies, impersonate=IMPERSONATE, timeout=30,
                )
            except Exception as e:
                log(tag, f"[✗] {label} retry exc: {type(e).__name__}: {e}")
                return None
            log(tag, f"[{label}] retry status={r2.status_code}")
            log(tag, f"[{label}] retry body={r2.text[:300]}")
            try:
                data2 = r2.json()
            except Exception:
                data2 = {}
            if r2.status_code in (200, 204):
                return data2
            time.sleep(2)
            continue

        return None
    return None


def decode_subject(subject):
    try:
        parts = decode_header(subject or "")
        out = ""
        for raw, enc in parts:
            out += raw.decode(enc or "utf-8", errors="replace") if isinstance(raw, bytes) else raw
        return out
    except Exception:
        return subject or ""


def extract_body(msg):
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition", ""))
            if ctype in ("text/html", "text/plain") and "attachment" not in disp:
                try:
                    body += part.get_payload(decode=True).decode(
                        part.get_content_charset() or "utf-8", errors="replace"
                    )
                except Exception:
                    pass
    else:
        try:
            body = msg.get_payload(decode=True).decode(
                msg.get_content_charset() or "utf-8", errors="replace"
            )
        except Exception:
            pass
    return body


CLICK_PATTERN = re.compile(r"https://click\.discord\.com/ls/click\?[^\s\"'<>]+")
VERIFY_FRAG = re.compile(r"verify[#?&]token=([^\s\"'<>]+)")


def imap_login_any(user, password, tag=""):
    last_err = None
    for host, port in IMAP_SERVERS:
        log(tag, f"[IMAP] пробую {host}:{port} для {user}")
        try:
            mail = imaplib.IMAP4_SSL(host, port)
            mail.login(user, password)
            log(tag, f"[IMAP] ✓ залогинился на {host}:{port}")
            return mail
        except Exception as e:
            last_err = e
            log(tag, f"[IMAP] ✗ {host}:{port} — {type(e).__name__}: {str(e)[:150]}")
            try:
                mail.logout()
            except Exception:
                pass
    return None


def resolve_click_to_verify_token(click_url: str, proxy: str | None, tag: str) -> str | None:
    proxies = {"http": proxy, "https": proxy} if proxy else None
    headers = {
        "accept": "*/*",
        "accept-language": ACCEPT_LANGUAGE,
        "user-agent": f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{CHROME_VERSION} Safari/537.36",
    }
    try:
        r = cffi_requests.get(
            click_url, headers=headers, proxies=proxies,
            impersonate=IMPERSONATE, timeout=30, allow_redirects=True,
        )
    except Exception as e:
        log(tag, f"[CLICK] GET exc: {type(e).__name__}: {e}")
        return None

    final_url = str(r.url)
    log(tag, f"[CLICK] final_url={final_url[:200]}")
    m = VERIFY_FRAG.search(final_url)
    if m:
        log(tag, f"[CLICK] ✓ verify_token={m.group(1)[:50]}...")
        return m.group(1)

    body = html.unescape(r.text or "")
    m = VERIFY_FRAG.search(body)
    if m:
        log(tag, f"[CLICK] ✓ verify_token из тела={m.group(1)[:50]}...")
        return m.group(1)

    log(tag, f"[CLICK] verify_token не найден, body[:300]={(r.text or '')[:300]!r}")
    return None


def fetch_verify_token(user, password, proxy: str | None, tag="", wait_sec=90) -> str | None:
    """
    IMAP -> последнее письмо "Verify Email" не старше 1 мин -> click -> verify#token=...
    """
    deadline = time.time() + wait_sec
    while time.time() < deadline:
        mail = imap_login_any(user, password, tag)
        if mail is None:
            time.sleep(POLL_INTERVAL)
            continue
        try:
            mail.select("INBOX")
            status, data = mail.search(None, "ALL")
            ids = data[0].split()
            if not ids:
                time.sleep(POLL_INTERVAL)
                continue
            latest_id = ids[-1]
            status, data = mail.fetch(latest_id, "(RFC822)")
            if not data or not data[0]:
                time.sleep(POLL_INTERVAL)
                continue
            raw = data[0][1]
            msg = email.message_from_bytes(raw)
            from_hdr = str(msg.get("From", "")).lower()
            subject = decode_subject(msg["Subject"])
            body = html.unescape(extract_body(msg))
            date_dt = None
            try:
                date_dt = parsedate_to_datetime(msg["Date"])
            except Exception:
                pass
        finally:
            try:
                mail.close()
            except Exception:
                pass
            try:
                mail.logout()
            except Exception:
                pass

        age = age_minutes(date_dt)
        age_s = f"{age:.1f} мин" if age is not None else "дата неизвестна"
        log(tag, f"[IMAP] последнее: from={from_hdr!r} subject={subject!r} age={age_s}")

        if "discord" not in from_hdr:
            time.sleep(POLL_INTERVAL)
            continue

        if age is None or age > MAX_AGE_MINUTES or age < MIN_AGE_MINUTES:
            log(tag, f"[IMAP] skip: возраст не в [{MIN_AGE_MINUTES}, {MAX_AGE_MINUTES}] ({age_s})")
            time.sleep(POLL_INTERVAL)
            continue

        m = CLICK_PATTERN.search(body)
        if not m:
            log(tag, "[IMAP] skip: нет click.discord.com/ls/click")
            time.sleep(POLL_INTERVAL)
            continue

        click_url = m.group(0)
        log(tag, f"[IMAP] ✓ click_url={click_url[:80]}... (age={age:.1f} мин)")
        vt = resolve_click_to_verify_token(click_url, proxy, tag)
        if vt:
            return vt
        time.sleep(POLL_INTERVAL)
    return None


def process_token(tok_entry: dict, email_entry: dict | None):
    token = tok_entry["token"]
    proxy = tok_entry.get("proxy", "")
    tag = f"[{token[:10]}...]"

    log(tag, f"[INIT] proxy={proxy or '(пусто)'}")

    # 1. POST /auth/verify/resend (204)
    resend_resp = post_with_captcha(
        VERIFY_RESEND_URL, {}, token, proxy, tag, "RESEND", attempts=3
    )
    if resend_resp is None:
        log(tag, "[✗] resend не прошёл")
        return

    # 2. IMAP -> verify_token (письмо не старше 1 мин)
    if email_entry is None:
        log(tag, "[✗] нет email/epass для IMAP")
        return
    log(tag, "[IMAP] жду письмо Verify Email (age <= 1 мин)...")
    verify_token = fetch_verify_token(
        email_entry["email"], email_entry["epass"], proxy, tag, wait_sec=90
    )
    if not verify_token:
        log(tag, "[✗] verify_token не найден")
        return

    # 3. POST /auth/verify (капча -> NoneCap -> retry) -> 200
    verify_resp = post_with_captcha(
        VERIFY_URL, {"token": verify_token}, token, proxy, tag, "VERIFY", attempts=5
    )
    if verify_resp is None:
        log(tag, "[✗] verify не прошёл")
        return

    log(tag, "[✓] email verified")
    # токен уже в tokens.txt — не удаляем


def main():
    log("[INIT]", f"читаю {TOKENS_FILE}")
    tokens = load_tokens(TOKENS_FILE)
    if not tokens:
        log("[ERR]", "[!] tokens.txt пуст")
        return
    log("[INIT]", f"токенов: {len(tokens)}")

    profiles = load_profiles_txt(PROFILES_TXT)
    log("[INIT]", f"профилей: {len(profiles)}")

    for i, tok_entry in enumerate(tokens):
        email_entry = profiles[i] if i < len(profiles) else None
        try:
            process_token(tok_entry, email_entry)
        except Exception as e:
            log(f"[{tok_entry['token'][:10]}...]", f"[✗] упал: {type(e).__name__}: {e}")
        time.sleep(1)

    log("[DONE]", "верификация завершена")


if __name__ == "__main__":
    main()

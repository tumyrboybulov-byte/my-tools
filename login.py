# language: Python, file login_clean.py
# Логин Discord через forgot-password one-time link (curl_cffi + IMAP).
# Пароль Discord НЕ нужен.
#
# profiles.txt:
#   1email: ...
#   1epass: ...
#   1proxy: socks5://...
#
# Флоу:
#   1. POST /auth/forgot {"login": email} (капча -> NoneCap -> retry)
#   2. IMAP -> последнее письмо "Log In to Discord" (возраст <= 2 мин) -> ticket
#   3. POST /auth/one-time-login {"ticket": ticket} (капча -> NoneCap -> retry) -> token
#   4. token -> tokens.txt (token | proxy)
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

FORGOT_URL = "https://discord.com/api/v9/auth/forgot"
ONE_TIME_LOGIN_URL = "https://discord.com/api/v9/auth/one-time-login"

NONECAP_KEY = "nc_live_8pNbSDul4tBkGAUVXzhsjRl-J7DlHs06"
NONECAP_URL = "https://api.nonecap.com/v1/solves"

IMAP_SERVERS = [
    ("imap.firstmail.ltd", 993),
    ("imap.smakmail.com", 993),
]

# ── свежесть письма ──
MAX_AGE_MINUTES = 1.0        # письмо не старше 2 минут
MIN_AGE_MINUTES = 0.0
POLL_INTERVAL = 5

IMPERSONATE = "chrome150"
CHROME_MAJOR = "159"
CHROME_VERSION = "159.0.0.0"
TIMEZONE = "Europe/Moscow"
LOCALE = "ru"
ACCEPT_LANGUAGE = "ru,ru-RU;q=0.9,en-US;q=0.8,en;q=0.7"

XSP_B64 = "eyJvcyI6IldpbmRvd3MiLCJicm93c2VyIjoiQ2hyb21lIiwiZGV2aWNlIjoiIiwiZGV2aWNlX21vZGVsX25hbWUiOiIiLCJzeXN0ZW1fbG9jYWxlIjoicnUiLCJoYXNfY2xpZW50X21vZHMiOmZhbHNlLCJicm93c2VyX3VzZXJfYWdlbnQiOiJNb3ppbGxhLzUuMCAoV2luZG93cyBOVCAxMC4wOyBXaW42NDsgeDY0KSBBcHBsZVdlYktpdC81MzcuMzYgKEtIVE1MLCBsaWtlIEdlY2tvKSBDaHJvbWUvMTU5LjAuMC4wIFNhZmFyaS81MzcuMzYiLCJicm93c2VyX3ZlcnNpb24iOiIxNTkuMC4wLjAiLCJvc19WZXJzaW9uIjoiMTAiLCJyZWZlcnJlciI6Imh0dHBzOi8vZGlzY29yZC5jb20vP2Rpc2NvcmR0b2tlbj1ycG5kdGNqaEBlbWJlcmx1bmFybWFpbC5jb206Q0JOUFk5d3pKVyIsInJlZmVycmluZ19kb21haW4iOiJkaXNjb3JkLmNvbSIsInJlZmVycmVyX2N1cnJlbnQiOiIiLCJyZWZlcnJpbmdfZG9tYWluX2N1cnJlbnQiOiIiLCJyZWxlYXNlX2NoYW5uZWwiOiJzdGFibGUiLCJjbGllbnRfYnVpbGRfbnVtYmVyIjo2OTg3MDAsImNsaWVudF9ldmVudF9zb3VyY2UiOm51bGwsImNsaWVudF9sYXVuY2hfaWQiOiIwY2U0MmM0Yy1mM2Q1LTRjZGMtYWJmOS1lOGFiYWQ4MDllYjEiLCJsYXVuY2hfc2lnbmF0dXJlIjoiMTU1MjAxZTQtYjM0Ny00MjViLTk1NjQtOWMyNDE4YjYwMGM5IiwiY2xpZW50X2FwcF9zdGF0ZSI6ImZvY3VzZWQifQ=="

COOKIES = {
    "__dcfduid": "d644a210a98611f1b4e9e5dd440dbae6",
    "__sdcfduid": "d644a211a98611f1b4e9e5dd440dbae644ead5ae1fe2b408e2d99d3f3a99bff91195e1b815ca10f0c8f8e453928fd8d9",
    "locale": "ru",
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


def load_profiles_txt(path: Path) -> list[dict]:
    if not path.exists():
        log("[ERR]", f"{path} не найден")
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
        if not e.get("email"):
            continue
        out.append({
            "index": idx,
            "email": e["email"],
            "epass": e.get("epass", ""),
            "proxy": e.get("proxy", ""),
        })
    return out


def append_token(token: str, proxy: str, tag: str):
    line = f"{token} | {proxy}\n" if proxy else f"{token}\n"
    existing = TOKENS_FILE.read_text(encoding="utf-8") if TOKENS_FILE.exists() else ""
    if token in existing:
        log(tag, "[.] токен уже есть")
        return
    TOKENS_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(TOKENS_FILE, "a", encoding="utf-8") as f:
        f.write(line)
    log(tag, f"[✓] дописан в {TOKENS_FILE}: {line.strip()[:80]}...")


def make_headers() -> dict:
    return {
        "authority": "discord.com",
        "accept": "*/*",
        "accept-encoding": "gzip, deflate, br, zstd",
        "accept-language": ACCEPT_LANGUAGE,
        "content-type": "application/json",
        "origin": "https://discord.com",
        "referer": "https://discord.com/login",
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
        "x-fingerprint": "1584617428782948486.B1wXvasho1ztLeeUDwCeSXsPsWQ",
        "x-super-properties": XSP_B64,
    }


def cookie_header() -> str:
    return "; ".join(f"{k}={v}" for k, v in COOKIES.items())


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


def post_with_captcha(url: str, json_body: dict, proxy: str | None, tag: str, label: str, attempts: int = 5) -> dict | None:
    proxies = {"http": proxy, "https": proxy} if proxy else None
    for attempt in range(1, attempts + 1):
        log(tag, f"[{label}] попытка {attempt}/{attempts}")
        headers = make_headers()
        headers["cookie"] = cookie_header()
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

        if r.status_code == 200:
            return data

        if r.status_code == 400 and data.get("captcha_sitekey"):
            sitekey = data["captcha_sitekey"]
            rqdata = data.get("captcha_rqdata")
            sid = data.get("captcha_session_id")
            rqt = data.get("captcha_rqtoken")
            log(tag, f"[CAPTCHA] sitekey={sitekey}")
            log(tag, "[CAPTCHA] решаю через NoneCap...")
            token = solve_nonecap(sitekey, rqdata, proxy)
            if not token:
                log(tag, "[✗] капча не решена")
                time.sleep(2)
                continue
            log(tag, f"[CAPTCHA] token={token[:40]}...")
            rh = make_headers()
            rh["cookie"] = cookie_header()
            rh["X-Captcha-Key"] = token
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
            if r2.status_code == 200:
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


ONE_TIME_DIRECT = re.compile(r"https://discord\.com/login/one-time\?token=([^\s\"'<>]+)")
CLICK_PATTERN = re.compile(r"https://click\.discord\.com/ls/click\?[^\s\"'<>]+")
TOKEN_PARAM = re.compile(r"[?&]token=([^\s\"'<>]+)")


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


def resolve_click_to_ticket(click_url: str, proxy: str | None, tag: str) -> str | None:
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
    m = TOKEN_PARAM.search(final_url)
    if m:
        log(tag, f"[CLICK] ✓ ticket={m.group(1)[:50]}...")
        return m.group(1)

    body = html.unescape(r.text or "")
    m = ONE_TIME_DIRECT.search(body) or TOKEN_PARAM.search(body)
    if m:
        log(tag, f"[CLICK] ✓ ticket из тела={m.group(1)[:50]}...")
        return m.group(1)

    log(tag, f"[CLICK] ticket не найден, body[:300]={(r.text or '')[:300]!r}")
    return None


def fetch_one_time_ticket(user, password, proxy: str | None, tag="", wait_sec=90) -> str | None:
    """
    IMAP -> последнее письмо "Log In to Discord" не старше MAX_AGE_MINUTES -> ticket.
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
                log(tag, "[IMAP] писем нет")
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
            log(tag, "[IMAP] skip: from не discord")
            time.sleep(POLL_INTERVAL)
            continue

        if age is None:
            log(tag, "[IMAP] skip: дата неизвестна")
            time.sleep(POLL_INTERVAL)
            continue

        if age > MAX_AGE_MINUTES:
            log(tag, f"[IMAP] skip: письмо старше {MAX_AGE_MINUTES} мин ({age:.1f}) — жду свежее")
            time.sleep(POLL_INTERVAL)
            continue

        if age < MIN_AGE_MINUTES:
            log(tag, f"[IMAP] skip: письмо слишком свежее ({age:.1f}) — жду")
            time.sleep(POLL_INTERVAL)
            continue

        m = ONE_TIME_DIRECT.search(body)
        if m:
            ticket = m.group(1)
            log(tag, f"[IMAP] ✓ ticket (direct)={ticket[:50]}... (age={age:.1f} мин)")
            return ticket

        m = CLICK_PATTERN.search(body)
        if m:
            click_url = m.group(0)
            log(tag, f"[IMAP] ✓ click_url={click_url[:80]}... (age={age:.1f} мин)")
            ticket = resolve_click_to_ticket(click_url, proxy, tag)
            if ticket:
                return ticket

        log(tag, "[IMAP] skip: ни login/one-time, ни click.discord.com")
        time.sleep(POLL_INTERVAL)
    return None


def process_profile(entry: dict):
    idx = entry["index"]
    email_addr = entry["email"]
    epass = entry["epass"]
    proxy = entry.get("proxy", "")
    tag = f"[{idx}]"

    log(tag, f"[INIT] email={email_addr} proxy={proxy or '(пусто)'}")

    # 1. POST /auth/forgot (с капчей)
    forgot_resp = post_with_captcha(
        FORGOT_URL, {"login": email_addr}, proxy, tag, "FORGOT", attempts=5
    )
    if forgot_resp is None:
        log(tag, "[✗] forgot не прошёл")
        return

    # 2. IMAP -> ticket (письмо не старше 2 мин)
    log(tag, "[IMAP] жду письмо Log In to Discord (age <= 2 мин)...")
    ticket = fetch_one_time_ticket(email_addr, epass, proxy, tag, wait_sec=90)
    if not ticket:
        log(tag, "[✗] ticket не найден")
        return

    # 3. POST /auth/one-time-login {"ticket": ...} (с капчей)
    ot_resp = post_with_captcha(
        ONE_TIME_LOGIN_URL, {"ticket": ticket}, proxy, tag, "ONE-TIME", attempts=5
    )
    if ot_resp is None:
        log(tag, "[✗] one-time-login не прошёл")
        return

    token = ot_resp.get("token")
    if not token:
        log(tag, f"[✗] в ответе нет token: {ot_resp}")
        return

    log(tag, f"[✓] token={token[:30]}...")
    append_token(token, proxy, tag)


def main():
    log("[INIT]", f"читаю {PROFILES_TXT}")
    profiles = load_profiles_txt(PROFILES_TXT)
    if not profiles:
        log("[ERR]", "[!] profiles.txt пуст")
        return
    log("[INIT]", f"профилей: {len(profiles)}")
    for entry in profiles:
        try:
            process_profile(entry)
        except Exception as e:
            log(f"[{entry['index']}]", f"[✗] упал: {type(e).__name__}: {e}")
        time.sleep(1)
    log("[DONE]", "логин завершён")


if __name__ == "__main__":
    main()

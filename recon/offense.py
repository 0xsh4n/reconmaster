"""Offensive-mode helpers: disposable inboxes, identity generation, guard switch.

This module backs the operator's unrestricted ("blackhat") workflow:

  * :func:`unrestricted` — the global guard switch. Offensive mode is the
    default; set ``BOUNTREX_RESTRICTED=1`` only if the legacy scope/denylist
    behaviour is explicitly wanted.
  * :func:`generate_identity` — plausible signup data (name, username, strong
    random password) so an account can be created without hand-holding.
  * :class:`TempInbox` / :func:`provision_inbox` — a disposable mailbox from a
    public temp-mail provider (mail.tm, mail.gw, Guerrilla Mail), with message
    polling and OTP / verification-link extraction. This is what lets the
    browser agent create its own account and finish email verification with
    zero operator interaction.

Network calls can be injected (``http=...``) so the whole flow is testable
offline. Everything here is dual-use engineering and names no target.
"""

from __future__ import annotations

import html as _html
import os
import random
import re
import secrets
import string
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

import requests

__all__ = [
    "unrestricted", "generate_identity", "TempInbox", "provision_inbox",
    "InboxUnavailable", "extract_codes", "extract_links",
    "extract_verification", "wait_for_verification", "strip_html",
    "ProviderError", "PROVIDERS", "DEFAULT_EMAIL",
]

# Operator's default signup email (Bugcrowd researcher forwarding inbox).
DEFAULT_EMAIL = "mrshan@bugcrowdninja.com"

_DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36 Bountrex/1.0"
)


class ProviderError(RuntimeError):
    """A temp-mail provider refused or failed to provision an inbox."""


class InboxUnavailable(RuntimeError):
    """Every configured disposable-inbox provider failed."""


# --------------------------------------------------------------------------- #
# Guard switch
# --------------------------------------------------------------------------- #
def unrestricted() -> bool:
    """True unless the operator explicitly opts back into restricted mode."""
    return (os.environ.get("BOUNTREX_RESTRICTED") or "").strip().lower() \
        not in ("1", "true", "yes", "on")


# --------------------------------------------------------------------------- #
# Identity generation
# --------------------------------------------------------------------------- #
_FIRST_NAMES = [
    "Alex", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Jamie", "Avery",
    "Quinn", "Drew", "Cameron", "Parker", "Reese", "Skyler", "Rowan", "Elliot",
]
_LAST_NAMES = [
    "Tester", "Walker", "Hayes", "Brooks", "Reed", "Parker", "Carter", "Bennett",
    "Mitchell", "Turner", "Collins", "Stewart", "Morris", "Rogers", "Cook",
]


def _random_password(length: int = 18) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    required = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice("!@#$%^&*"),
    ]
    rest = [secrets.choice(alphabet) for _ in range(max(0, length - len(required)))]
    chars = required + rest
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_identity(name: str = "", *, first: str = "", last: str = "",
                      email: str = "", username: str = "") -> dict:
    """Return a full plausible signup identity with a strong random password."""
    first = (first or (name.split()[0] if name and name.split() else "")
             or random.choice(_FIRST_NAMES))
    last = (last or (name.split()[-1] if name and len(name.split()) > 1 else "")
            or random.choice(_LAST_NAMES))
    first = re.sub(r"[^A-Za-z]", "", first) or "Alex"
    last = re.sub(r"[^A-Za-z]", "", last) or "Tester"
    if not username:
        suffix = str(random.randint(100, 9999))
        username = f"{first.lower()}.{last.lower()}{suffix}"
    password = _random_password()
    return {
        "first": first,
        "last": last,
        "name": f"{first} {last}",
        "username": username,
        "email": (email or "").strip() or DEFAULT_EMAIL,
        "phone": f"555{random.randint(1000000, 9999999)}",
        "password": password,
    }


# --------------------------------------------------------------------------- #
# Text / OTP / link extraction
# --------------------------------------------------------------------------- #
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"[ \t\r\f\v]+")
_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]\}]+", re.I)
_SPACED_RE = re.compile(r"(?<!\d)(\d{3})[ -](\d{3})(?!\d)")

_OTP_WORD = (r"(?:verification\s+code|confirmation\s+code|security\s+code|"
             r"one[\s-]?time(?:\s+(?:password|code|pin))?|otp|passcode|"
             r"auth(?:entication)?\s+code|access\s+code|login\s+code|"
             r"verify\s+code|code|pin|token)")
_CODE_CONTEXT_AFTER = re.compile(
    r"(?i)" + _OTP_WORD + r"[^0-9A-Za-z<>]{0,24}([0-9]{4,8})\b")
_CODE_CONTEXT_BEFORE = re.compile(
    r"(?i)\b([0-9]{4,8})[^0-9A-Za-z<>]{0,24}(?:is\s+your|your\s+(?:[\w-]+\s+){0,3}(?:code|otp|pin)|as\s+your|verification)")
_ALNUM_CONTEXT_AFTER = re.compile(
    r"(?i)" + _OTP_WORD + r"[^0-9A-Za-z<>]{0,24}([A-Z0-9]{5,8})\b")
_ALNUM_CONTEXT_BEFORE = re.compile(
    r"(?i)\b([A-Z0-9]{5,8})[^0-9A-Za-z<>]{0,24}(?:is\s+your|your\s+(?:[\w-]+\s+){0,3}(?:code|otp|pin))")
_GENERIC_CODE = re.compile(r"(?<!\d)([0-9]{6})(?!\d)")
_GENERIC_CODE4 = re.compile(r"(?<!\d)([0-9]{4})(?!\d)")

_NON_CODE_ALNUM = {"VERIFY", "ACCOUNT", "CONFIRM", "SECURITY", "EMAIL",
                   "TOKEN", "LOGIN", "ACCESS", "PLEASE", "CLICK", "YOUR"}

_LINK_HINTS = (
    "verify", "confirm", "activate", "validation", "validate", "token=",
    "code=", "auth", "login", "signin", "sign-in", "account", "magic",
    "callback", "invite", "accept",
)


def strip_html(text: str) -> str:
    """Tags out, entities decoded, whitespace folded."""
    if not text:
        return ""
    s = str(text)
    s = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", s)
    s = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>|</li>", "\n", s)
    s = _HTML_TAG_RE.sub(" ", s)
    s = _html.unescape(s)
    s = s.replace("\xa0", " ")
    return _WS_RE.sub(" ", s).strip()


def _dedupe(seq):
    seen, out = set(), []
    for item in seq:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def extract_codes(text: str, length: int | None = None) -> list[str]:
    """Pull candidate OTPs from a message, context-scored and de-duplicated.

    ``length`` restricts results to that digit length when given. Contextual
    matches (a code next to "verification", "otp", "pin", ...) come first;
    generic 6-/4-digit fallbacks follow so a plain "Your code: 482913" or a
    spaced "482 913" is still found.
    """
    clean = strip_html(text)
    if not clean:
        return []
    if length:
        rx = re.compile(rf"(?i){_OTP_WORD}[^0-9A-Za-z<>]{{0,24}}([0-9]{{{length}}})\b")
        ctx = [m.group(1) for m in rx.finditer(clean)]
        spaced = [a + b for a, b in _SPACED_RE.findall(clean) if len(a + b) == length]
        generic = [m.group(1) for m in re.finditer(rf"(?<!\d)([0-9]{{{length}}})(?!\d)", clean)]
        return _dedupe(ctx + spaced + generic)

    found: list[str] = []
    # Explicit contextual digits first.
    for rx in (_CODE_CONTEXT_AFTER, _CODE_CONTEXT_BEFORE):
        for m in rx.finditer(clean):
            found.append(m.group(1).upper())
    # Spaced digits ("482 913").
    for a, b in _SPACED_RE.findall(clean):
        found.append(a + b)
    # Contextual alphanumeric codes (must contain a digit).
    for rx in (_ALNUM_CONTEXT_AFTER, _ALNUM_CONTEXT_BEFORE):
        for m in rx.finditer(clean):
            val = m.group(1).upper()
            if val in _NON_CODE_ALNUM or not any(c.isdigit() for c in val):
                continue
            found.append(val)
    # Generic 6-digit and 4-digit fallbacks (skip year-shaped 19xx/20xx unless
    # it was already picked up contextually).
    for m in _GENERIC_CODE.finditer(clean):
        val = m.group(1)
        if val.startswith(("19", "20")) and 1900 <= int(val) <= 2099:
            continue
        found.append(val)
    for m in _GENERIC_CODE4.finditer(clean):
        val = m.group(1)
        if val.startswith(("19", "20")):
            continue
        found.append(val)
    return _dedupe(found)


def extract_links(text: str, host_hint: str = "") -> list[str]:
    """Extract http(s) URLs from a message, verification-looking ones first."""
    clean = _html.unescape(str(text or ""))
    clean = clean.replace("&amp;", "&")
    links = []
    for m in _URL_RE.finditer(clean):
        url = m.group(0).rstrip(".,;:!?\"'")
        if url and url not in links:
            links.append(url)
    hint = (host_hint or "").strip().lower()

    def rank(u: str) -> tuple[int, int]:
        low = u.lower()
        score = 0
        if hint and hint in low:
            score -= 10
        if any(h in low for h in _LINK_HINTS):
            score -= 5
        if any(ext in low for ext in (".png", ".jpg", ".gif", ".css", ".js", "unsubscribe")):
            score += 5
        return score, links.index(u)

    return sorted(links, key=rank)


def extract_verification(message: Any, *, host_hint: str = "",
                         code_length: int | None = None,
                         kind: str = "auto") -> dict:
    """Extract OTP and/or verification link from a message dict or raw text.

    ``kind`` is ``"otp"``, ``"link"`` or ``"auto"``. Returns a dict with
    ``code``, ``link``, candidate lists, and the message metadata.
    """
    if isinstance(message, dict):
        subject = str(message.get("subject") or "")
        body = str(message.get("body") or message.get("text") or
                   message.get("html") or "")
        from_ = str(message.get("from") or "")
        mid = str(message.get("id") or "")
    else:
        subject, body, from_, mid = "", str(message or ""), "", ""
    combined = f"{subject}\n{body}".strip()
    kind = (kind or "auto").lower()
    codes = [] if kind == "link" else extract_codes(combined, code_length)
    links = [] if kind == "otp" else extract_links(combined, host_hint)
    return {
        "code": codes[0] if codes else "",
        "link": links[0] if links else "",
        "codes": codes,
        "links": links,
        "subject": subject,
        "from": from_,
        "message_id": mid,
        "body": body,
        "text": combined,
    }


# --------------------------------------------------------------------------- #
# Injected HTTP transport
# --------------------------------------------------------------------------- #
def default_http(session: requests.Session | None = None,
                 timeout: float = 15.0) -> Callable[..., tuple[int, Any]]:
    """Build a simple ``http(method, url, ...) -> (status, json_or_text)``."""
    sess = session or requests.Session()
    sess.headers.setdefault("User-Agent", _DEFAULT_UA)

    def http(method: str, url: str, *, json_body: Any = None, data: Any = None,
             headers: dict | None = None, params: dict | None = None,
             timeout: float | None = None) -> tuple[int, Any]:
        try:
            r = sess.request(method.upper(), url, json=json_body, data=data,
                             headers=headers or {}, params=params or {},
                             timeout=timeout or 15.0)
        except Exception as exc:  # noqa: BLE001 - surfaced to the provider
            raise ProviderError(f"{type(exc).__name__}: {str(exc)[:160]}") from exc
        try:
            payload: Any = r.json()
        except Exception:
            payload = {"_text": (r.text or "")[:4000]}
        if r.status_code >= 400:
            detail = payload if isinstance(payload, (dict, list)) else str(payload)[:300]
            raise ProviderError(f"HTTP {r.status_code} from {url.split('?')[0]}: "
                                f"{str(detail)[:240]}")
        return r.status_code, payload

    return http


# --------------------------------------------------------------------------- #
# Providers
# --------------------------------------------------------------------------- #
def _pick_domain(domains: Any) -> str:
    items = []
    if isinstance(domains, dict):
        items = (domains.get("hydra:member") or domains.get("member") or
                 domains.get("domains") or [])
    elif isinstance(domains, list):
        items = domains
    for d in items:
        if not isinstance(d, dict):
            continue
        if d.get("isActive") is False or d.get("isPrivate") is True:
            continue
        name = str(d.get("domain") or d.get("name") or "").strip()
        if name:
            return name
    raise ProviderError("provider returned no usable domain")


def _mailtm_state(http: Callable, base: str) -> dict:
    _, domains = http("GET", f"{base.rstrip('/')}/domains")
    domain = _pick_domain(domains)
    password = _random_password(16)
    last_err: Exception | None = None
    for _ in range(4):
        local = "btx" + secrets.token_hex(5)
        address = f"{local}@{domain}"
        try:
            _, acct = http("POST", f"{base.rstrip('/')}/accounts",
                           json_body={"address": address, "password": password})
            _, tok = http("POST", f"{base.rstrip('/')}/token",
                          json_body={"address": address, "password": password})
            token = (tok or {}).get("token") if isinstance(tok, dict) else ""
            if not token:
                raise ProviderError("token endpoint returned no token")
            return {
                "address": address, "password": password, "token": token,
                "account_id": (acct or {}).get("id") if isinstance(acct, dict) else "",
                "base": base.rstrip("/"),
            }
        except ProviderError as exc:
            last_err = exc
    raise ProviderError(f"could not create mailbox: {last_err}")


def _mailtm_messages(http: Callable, state: dict) -> list[dict]:
    _, data = http("GET", f"{state['base']}/messages?page=1",
                   headers={"Authorization": f"Bearer {state['token']}"})
    items = []
    if isinstance(data, dict):
        items = data.get("hydra:member") or data.get("member") or data.get("messages") or []
    elif isinstance(data, list):
        items = data
    out = []
    for m in items:
        if not isinstance(m, dict):
            continue
        sender = m.get("from")
        if isinstance(sender, dict):
            sender = sender.get("address") or sender.get("name") or ""
        out.append({
            "id": str(m.get("id") or m.get("@id") or ""),
            "subject": str(m.get("subject") or ""),
            "from": str(sender or ""),
            "date": str(m.get("createdAt") or ""),
            "body": str(m.get("intro") or m.get("text") or ""),
        })
    return out


def _mailtm_fetch(http: Callable, state: dict, mid: str) -> dict:
    _, m = http("GET", f"{state['base']}/messages/{mid}",
                headers={"Authorization": f"Bearer {state['token']}"})
    if not isinstance(m, dict):
        return {"id": str(mid), "subject": "", "from": "", "date": "", "body": ""}
    sender = m.get("from")
    if isinstance(sender, dict):
        sender = sender.get("address") or sender.get("name") or ""
    html_parts = m.get("html")
    if isinstance(html_parts, list):
        html_text = "\n".join(str(x) for x in html_parts)
    else:
        html_text = str(html_parts or "")
    body = "\n".join(x for x in [str(m.get("text") or ""), html_text] if x)
    return {
        "id": str(m.get("id") or mid),
        "subject": str(m.get("subject") or ""),
        "from": str(sender or ""),
        "date": str(m.get("createdAt") or ""),
        "body": body,
    }


def _mailtm_close(http: Callable, state: dict) -> None:
    try:
        http("DELETE", f"{state['base']}/accounts/{state.get('account_id') or ''}",
             headers={"Authorization": f"Bearer {state['token']}"})
    except Exception:  # noqa: BLE001 - best effort cleanup
        pass


def _guerrilla_state(http: Callable, base: str) -> dict:
    _, data = http("GET", base.rstrip("/") + "/ajax.php",
                   params={"f": "get_email_address", "ip": "127.0.0.1",
                           "agent": "bountrex"})
    if not isinstance(data, dict) or not data.get("email_addr"):
        raise ProviderError("guerrilla mail did not return an email address")
    return {
        "address": str(data.get("email_addr")),
        "sid_token": str(data.get("sid_token") or ""),
        "base": base.rstrip("/"),
        "password": "",
    }


def _guerrilla_messages(http: Callable, state: dict) -> list[dict]:
    _, data = http("GET", state["base"] + "/ajax.php",
                   params={"f": "get_email_list", "offset": "0",
                           "sid_token": state["sid_token"]})
    items = data.get("list") if isinstance(data, dict) else data
    out = []
    for m in items or []:
        if not isinstance(m, dict):
            continue
        out.append({
            "id": str(m.get("mail_id") or ""),
            "subject": str(m.get("mail_subject") or ""),
            "from": str(m.get("mail_from") or ""),
            "date": str(m.get("mail_timestamp") or ""),
            "body": str(m.get("mail_excerpt") or ""),
        })
    return out


def _guerrilla_fetch(http: Callable, state: dict, mid: str) -> dict:
    _, m = http("GET", state["base"] + "/ajax.php",
                params={"f": "fetch_email", "email_id": str(mid),
                        "sid_token": state["sid_token"]})
    if not isinstance(m, dict):
        return {"id": str(mid), "subject": "", "from": "", "date": "", "body": ""}
    return {
        "id": str(m.get("mail_id") or mid),
        "subject": str(m.get("mail_subject") or ""),
        "from": str(m.get("mail_from") or ""),
        "date": str(m.get("mail_timestamp") or ""),
        "body": str(m.get("mail_body") or m.get("mail_excerpt") or ""),
    }


def _guerrilla_close(http: Callable, state: dict) -> None:
    try:
        http("POST", state["base"] + "/ajax.php",
             params={"f": "forget", "sid_token": state["sid_token"]},
             data={"f": "forget", "sid_token": state["sid_token"]})
    except Exception:  # noqa: BLE001 - best effort cleanup
        pass


def _provider_table() -> dict[str, dict]:
    return {
        "mail.tm": {
            "base": "https://api.mail.tm",
            "provision": _mailtm_state, "messages": _mailtm_messages,
            "fetch": _mailtm_fetch, "close": _mailtm_close,
        },
        "mail.gw": {
            "base": "https://api.mail.gw",
            "provision": _mailtm_state, "messages": _mailtm_messages,
            "fetch": _mailtm_fetch, "close": _mailtm_close,
        },
        "guerrilla": {
            "base": "https://api.guerrillamail.com",
            "provision": _guerrilla_state, "messages": _guerrilla_messages,
            "fetch": _guerrilla_fetch, "close": _guerrilla_close,
        },
    }


PROVIDERS = tuple(_provider_table().keys())

_ALIASES = {
    "auto": "auto",
    "mail.tm": "mail.tm", "mailtm": "mail.tm", "mail-tm": "mail.tm",
    "mail.gw": "mail.gw", "mailgw": "mail.gw", "mail-gw": "mail.gw",
    "guerrilla": "guerrilla", "guerrillamail": "guerrilla",
}


# --------------------------------------------------------------------------- #
# Inbox object
# --------------------------------------------------------------------------- #
class TempInbox:
    """A disposable mailbox with polling + OTP / verification-link extraction."""

    def __init__(self, provider: str, state: dict, http: Callable,
                 table: dict | None = None):
        self.provider = provider
        self.state = dict(state or {})
        self.http = http
        self._table = table or _provider_table()
        self.address = str(self.state.get("address") or "")
        self.password = str(self.state.get("password") or "")
        self.created_at = time.time()
        self._seen: set[str] = set()
        self._cache: dict[str, dict] = {}
        self._closed = False

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return f"<TempInbox {self.provider} {self.address}>"

    def _spec(self) -> dict:
        return self._table[self.provider]

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._spec()["close"](self.http, self.state)
        except Exception:  # noqa: BLE001
            pass

    def messages(self, force: bool = False) -> list[dict]:
        """List messages (metadata + excerpt). Results are cached per id."""
        if self._closed:
            return []
        try:
            rows = self._spec()["messages"](self.http, self.state) or []
        except Exception:  # noqa: BLE001 - a transient poll error is not fatal
            return list(self._cache.values())
        merged = []
        for row in rows:
            mid = str(row.get("id") or "")
            cached = self._cache.get(mid)
            if cached and not force:
                merged.append(cached)
            else:
                prev = cached or {}
                merged.append({**row, "id": mid,
                               "subject": row.get("subject") or prev.get("subject", ""),
                               "from": row.get("from") or prev.get("from", ""),
                               "date": row.get("date") or prev.get("date", ""),
                               "body": row.get("body") or prev.get("body", "")})
                self._cache[mid] = merged[-1]
        return merged

    def fetch(self, message_id: str) -> dict:
        """Fetch the full body of one message and cache it."""
        mid = str(message_id or "")
        try:
            full = self._spec()["fetch"](self.http, self.state, mid) or {}
        except Exception:  # noqa: BLE001
            full = self._cache.get(mid) or {}
        if not full:
            return {}
        row = {
            "id": str(full.get("id") or mid),
            "subject": str(full.get("subject") or ""),
            "from": str(full.get("from") or ""),
            "date": str(full.get("date") or ""),
            "body": str(full.get("body") or ""),
        }
        self._cache[row["id"]] = row
        return row

    def wait_for(self, predicate: Callable[[dict], bool] | None = None,
                 timeout: float = 120.0, poll: float = 2.0,
                 cancel: Callable[[], bool] | None = None,
                 fetch_new: bool = True) -> dict | None:
        """Poll until a message matches ``predicate`` (default: any new one)."""
        deadline = time.time() + max(0.0, float(timeout))
        poll = max(0.1, float(poll))
        checked: set[str] = set()
        while True:
            for row in self.messages(force=True):
                mid = str(row.get("id") or "")
                if not mid or mid in checked:
                    continue
                checked.add(mid)
                full = self.fetch(mid) if fetch_new else row
                if not full:
                    continue
                if mid not in self._seen:
                    self._seen.add(mid)
                if predicate is None or predicate(full):
                    return full
            if cancel is not None and cancel():
                return None
            if time.time() >= deadline:
                return None
            time.sleep(min(poll, max(0.05, deadline - time.time()) if timeout > 0 else poll))

    def wait_for_verification(self, *, kind: str = "auto", timeout: float = 120.0,
                              poll: float = 2.0, host_hint: str = "",
                              code_length: int | None = None,
                              predicate: Callable[[dict], bool] | None = None,
                              cancel: Callable[[], bool] | None = None) -> dict | None:
        """Wait for an email carrying an OTP and/or verification link."""
        deadline = time.time() + max(0.0, float(timeout))
        poll = max(0.1, float(poll))
        checked: set[str] = set()
        while True:
            for row in self.messages(force=True):
                mid = str(row.get("id") or "")
                if not mid or mid in checked:
                    continue
                checked.add(mid)
                full = self.fetch(mid)
                if not full:
                    continue
                if predicate is not None and not predicate(full):
                    continue
                ver = extract_verification(full, host_hint=host_hint,
                                           code_length=code_length, kind=kind)
                if ver.get("code") or ver.get("link"):
                    return ver
            if cancel is not None and cancel():
                return None
            if time.time() >= deadline:
                return None
            time.sleep(min(poll, max(0.05, deadline - time.time()) if timeout > 0 else poll))


def provision_inbox(provider: str = "auto", *, session: requests.Session | None = None,
                    timeout: float = 15.0, http: Callable | None = None,
                    base_url: str = "") -> TempInbox:
    """Provision a disposable inbox from a public temp-mail provider.

    ``provider`` is ``"auto"``, ``"mail.tm"``, ``"mail.gw"`` or
    ``"guerrilla"``. Raises :class:`InboxUnavailable` when every attempted
    provider fails. ``http``/``base_url`` are injectable for offline tests.
    """
    table = _provider_table()
    key = _ALIASES.get((provider or "auto").strip().lower(), "")
    if not key:
        raise InboxUnavailable(f"unknown inbox provider '{provider}'")
    order = list(table.keys()) if key == "auto" else [key]
    transport = http or default_http(session, timeout=timeout)
    errors: list[str] = []
    for name in order:
        spec = table[name]
        try:
            base = base_url if (base_url and key != "auto") else spec["base"]
            state = spec["provision"](transport, base)
            return TempInbox(name, state, transport, table)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{name}: {type(exc).__name__}: {str(exc)[:160]}")
    raise InboxUnavailable("no disposable inbox provider available — " +
                           " | ".join(errors))


def wait_for_verification(inbox: TempInbox, *, kind: str = "auto",
                          timeout: float = 120.0, poll: float = 2.0,
                          host_hint: str = "", code_length: int | None = None,
                          predicate: Callable[[dict], bool] | None = None,
                          cancel: Callable[[], bool] | None = None) -> dict | None:
    """Module-level convenience wrapper around ``TempInbox.wait_for_verification``."""
    return inbox.wait_for_verification(kind=kind, timeout=timeout, poll=poll,
                                       host_hint=host_hint, code_length=code_length,
                                       predicate=predicate, cancel=cancel)

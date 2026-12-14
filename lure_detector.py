"""Score incoming emails for Business Email Compromise (BEC) payment lures.

A BEC lure is an email that tries to get money sent to the attacker, for
example "our bank details have changed, please pay the invoice to this new
account today". It usually has no malware, so normal filters miss it.

MITRE ATT&CK: T1566 Phishing and T1656 Impersonation.
"""

import html
import re


T1566 = "T1566 Phishing"
T1656 = "T1656 Impersonation"

FINANCE_RE = re.compile(
    r"\b(?:invoice|payment|remittance|wire transfer|bank transfer|"
    r"purchase order|accounts payable|overdue|past due|balance due|"
    r"swift|iban|sort code|routing number|account number|ach)\b",
    re.IGNORECASE,
)

BANK_CHANGE_RE = re.compile(
    r"\b(?:new|updated|changed?|different|alternative|alternate)\s+"
    r"(?:bank(?:ing)?|account|payment|remittance)\s+"
    r"(?:details|information|info|account)\b"
    r"|\b(?:bank(?:ing)?|account|payment)\s+(?:details|information)\s+"
    r"(?:have|has)\s+(?:changed|been updated)\b"
    r"|\bchange\s+of\s+bank(?:ing)?\b",
    re.IGNORECASE,
)

URGENCY_RE = re.compile(
    r"\b(?:urgent(?:ly)?|immediately|asap|as soon as possible|"
    r"today|end of (?:the )?day|right away|time[- ]sensitive|"
    r"final notice|before \d{1,2}(?::\d{2})?\s?(?:am|pm))\b",
    re.IGNORECASE,
)

SECRECY_RE = re.compile(
    r"\b(?:confidential|keep this (?:between us|quiet|private)|"
    r"do not (?:call|discuss|share)|don't (?:call|discuss|share)|"
    r"i(?:'m| am) in a meeting|can(?:'t|not) talk now|"
    r"reply (?:only )?by email)\b",
    re.IGNORECASE,
)

GIFT_CARD_RE = re.compile(
    r"\b(?:gift ?cards?|itunes cards?|apple cards?|google play cards?|"
    r"steam cards?|scratch(?:ed)? (?:the )?codes?)\b",
    re.IGNORECASE,
)


def _address(field):
    return ((field or {}).get("emailAddress") or {}).get("address", "").strip().lower()


def _domain(address):
    return address.rsplit("@", 1)[-1] if "@" in address else ""


def _message_text(message):
    body = message.get("body") or ""
    if isinstance(body, dict):
        body = body.get("content") or ""
    body = re.sub(r"<[^>]*>", " ", html.unescape(str(body)))
    return f"{message.get('subject') or ''}\n{message.get('bodyPreview') or ''}\n{body}"


def _severity(score):
    if score >= 8:
        return "critical"
    if score >= 5:
        return "high"
    if score >= 3:
        return "medium"
    if score >= 1:
        return "low"
    return "info"


def analyze_message(message):
    """Return a finding dict with a score, severity, reasons and MITRE IDs."""
    text = _message_text(message)
    from_address = _address(message.get("from"))
    sender_address = _address(message.get("sender"))
    reply_to = [_address(item) for item in message.get("replyTo") or []]
    reply_to = [address for address in reply_to if address]

    score = 0
    reasons = []
    techniques = set()

    finance_terms = sorted({match.lower() for match in FINANCE_RE.findall(text)})
    if finance_terms:
        score += 1
        reasons.append("Finance words: " + ", ".join(finance_terms))

    if BANK_CHANGE_RE.search(text):
        score += 4
        techniques.add(T1566)
        reasons.append("Asks to use new or changed bank details")

    if GIFT_CARD_RE.search(text):
        score += 4
        techniques.add(T1566)
        reasons.append("Asks for gift cards")

    if URGENCY_RE.search(text):
        score += 1
        reasons.append("Urgent language")

    if SECRECY_RE.search(text):
        score += 2
        reasons.append("Asks for secrecy or email-only contact")

    from_domain = _domain(from_address)
    mismatched = [
        address for address in reply_to
        if from_domain and _domain(address) != from_domain
    ]
    if mismatched:
        score += 3
        techniques.add(T1656)
        reasons.append(
            f"Reply-To ({', '.join(mismatched)}) differs from From domain ({from_domain})"
        )

    if sender_address and from_address and _domain(sender_address) != from_domain:
        score += 2
        techniques.add(T1656)
        reasons.append(
            f"Sent on behalf: Sender {sender_address} is not From {from_address}"
        )

    # Finance words alone are normal business. Only count urgency and
    # secrecy as a lure when money is part of the email.
    if not finance_terms and not techniques:
        score = 0

    if not reasons:
        reasons.append("No BEC lure signals found")

    return {
        "message_id": message.get("id"),
        "subject": message.get("subject") or "(no subject)",
        "from": from_address or "unknown sender",
        "received_at": message.get("receivedDateTime"),
        "web_link": message.get("webLink"),
        "score": score,
        "severity": _severity(score),
        "reasons": reasons,
        "mitre": sorted(techniques),
    }

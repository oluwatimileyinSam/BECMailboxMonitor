"""Score Outlook inbox rules for signs of Business Email Compromise (BEC).

Attackers who take over a mailbox often add inbox rules to:
  - forward or redirect mail to an outside address
    (MITRE ATT&CK T1114.003 Email Collection: Email Forwarding Rule)
  - hide replies about payments by deleting them, marking them read,
    or moving them to a folder nobody checks
    (MITRE ATT&CK T1564.008 Hide Artifacts: Email Hiding Rules)
"""

import hashlib
import json
import re


T1114_003 = "T1114.003 Email Forwarding Rule"
T1564_008 = "T1564.008 Email Hiding Rules"

# Folders that attackers like because the owner rarely opens them.
RARELY_CHECKED_FOLDERS = {
    "rss feeds",
    "rss subscriptions",
    "archive",
    "conversation history",
    "deleted items",
    "junk email",
    "notes",
}

# Words an attacker filters on to catch (and hide) payment or alert emails.
SENSITIVE_KEYWORDS = {
    "invoice", "payment", "pay", "wire", "transfer", "bank", "account",
    "remittance", "ach", "swift", "iban", "statement", "receipt",
    "fraud", "phish", "hacked", "compromised", "suspicious",
    "security", "password", "verify", "mfa", "helpdesk", "it support",
}

FORWARD_ACTIONS = ("forwardTo", "redirectTo", "forwardAsAttachmentTo")
KEYWORD_CONDITIONS = (
    "subjectContains",
    "bodyContains",
    "bodyOrSubjectContains",
    "senderContains",
    "headerContains",
)

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def rule_fingerprint(rule):
    """A short hash of the parts of a rule that matter. Changes if the rule changes."""
    important = {
        "displayName": rule.get("displayName"),
        "isEnabled": rule.get("isEnabled"),
        "conditions": rule.get("conditions"),
        "exceptions": rule.get("exceptions"),
        "actions": rule.get("actions"),
    }
    raw = json.dumps(important, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _domain(address):
    address = (address or "").strip().lower()
    return address.rsplit("@", 1)[-1] if "@" in address else ""


def _recipient_addresses(recipients):
    addresses = []
    for item in recipients or []:
        address = (item.get("emailAddress") or {}).get("address")
        if address:
            addresses.append(address.strip().lower())
    return addresses


def _keywords_in_conditions(rule):
    """Return sensitive words the rule is filtering on."""
    found = set()
    for section in ("conditions", "exceptions"):
        block = rule.get(section) or {}
        for field in KEYWORD_CONDITIONS:
            for phrase in block.get(field) or []:
                phrase_lower = str(phrase).lower()
                for keyword in SENSITIVE_KEYWORDS:
                    if re.search(rf"\b{re.escape(keyword)}\b", phrase_lower):
                        found.add(keyword)
    return sorted(found)


def _looks_hidden_name(name):
    """Names like '.', '..', 'a' or '   ' are a common attacker habit."""
    stripped = (name or "").strip()
    return len(stripped) <= 2 or not any(char.isalnum() for char in stripped)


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


def analyze_rule(rule, mailbox_address="", folder_names=None):
    """Return a finding dict with a score, severity, reasons and MITRE IDs.

    folder_names maps a folder ID to its display name, so a 'move to folder'
    action can be judged by where the mail ends up.
    """
    folder_names = folder_names or {}
    actions = rule.get("actions") or {}
    mailbox_domain = _domain(mailbox_address)

    score = 0
    reasons = []
    techniques = set()

    # 1. Forwarding and redirecting (data theft).
    forward_targets = []
    for action in FORWARD_ACTIONS:
        forward_targets.extend(_recipient_addresses(actions.get(action)))

    if forward_targets:
        techniques.add(T1114_003)
        external = [
            address for address in forward_targets
            if mailbox_domain and _domain(address) != mailbox_domain
        ]
        if external:
            score += 6
            reasons.append("Forwards mail to an external address: " + ", ".join(external))
        else:
            score += 3
            reasons.append("Forwards mail to: " + ", ".join(forward_targets))

    # 2. Deleting mail (hiding).
    if actions.get("delete") or actions.get("permanentDelete"):
        techniques.add(T1564_008)
        score += 4
        reasons.append(
            "Permanently deletes matching mail"
            if actions.get("permanentDelete")
            else "Deletes matching mail"
        )

    # 3. Moving mail to a folder nobody checks (hiding).
    move_target = actions.get("moveToFolder")
    if move_target:
        folder_name = folder_names.get(move_target) or "unknown folder"
        if folder_name.strip().lower() in RARELY_CHECKED_FOLDERS:
            techniques.add(T1564_008)
            score += 4
            reasons.append(f"Moves mail to a rarely checked folder: {folder_name}")
        else:
            reasons.append(f"Moves mail to: {folder_name}")

    # 4. Marking as read so the owner does not notice new mail.
    if actions.get("markAsRead"):
        techniques.add(T1564_008)
        score += 2
        reasons.append("Marks matching mail as read")

    # 5. Filtering on payment or security words.
    keywords = _keywords_in_conditions(rule)
    if keywords:
        score += 3
        reasons.append("Filters on sensitive words: " + ", ".join(keywords))

    # 6. A name designed not to be noticed.
    if _looks_hidden_name(rule.get("displayName")):
        score += 2
        reasons.append(f"Suspicious rule name: '{rule.get('displayName') or ''}'")

    # 7. Stops other rules from running, often paired with hiding.
    if actions.get("stopProcessingRules") and techniques:
        score += 1
        reasons.append("Stops other rules from processing the mail")

    if rule.get("isEnabled") is False:
        reasons.append("Rule is currently disabled")
        score = max(0, score - 2)

    if not reasons:
        reasons.append("No suspicious actions found")

    return {
        "rule_id": rule.get("id"),
        "rule_name": rule.get("displayName") or "(no name)",
        "enabled": rule.get("isEnabled", True),
        "score": score,
        "severity": _severity(score),
        "reasons": reasons,
        "mitre": sorted(techniques),
        "fingerprint": rule_fingerprint(rule),
    }


def is_alert_worthy(finding, minimum="medium"):
    return SEVERITY_ORDER.index(finding["severity"]) >= SEVERITY_ORDER.index(minimum)

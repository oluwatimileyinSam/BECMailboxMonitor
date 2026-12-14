"""Turn findings into short plain-text alerts for the console and Telegram."""

import re


SUGGESTED_RULE_ACTION = (
    "Next steps: confirm with the mailbox owner, disable the rule, reset the "
    "password, revoke sessions, and review sign-in logs."
)
SUGGESTED_LURE_ACTION = (
    "Next steps: do not pay. Call the sender on a known phone number to verify, "
    "and report the email to the security team."
)


def _clean(value):
    return re.sub(r"\s+", " ", str(value or "")).strip()


def format_rule_alert(finding, mailbox, status):
    lines = [
        f"[{finding['severity'].upper()}] Suspicious inbox rule ({status})",
        f"Mailbox: {_clean(mailbox)}",
        f"Rule: {_clean(finding['rule_name'])}",
        f"Score: {finding['score']}",
    ]
    if finding["mitre"]:
        lines.append("MITRE ATT&CK: " + ", ".join(finding["mitre"]))
    lines.append("Why:")
    lines.extend(f"- {_clean(reason)}" for reason in finding["reasons"])
    lines.append(SUGGESTED_RULE_ACTION)
    return "\n".join(lines)


def format_lure_alert(finding, mailbox):
    lines = [
        f"[{finding['severity'].upper()}] Possible BEC payment lure",
        f"Mailbox: {_clean(mailbox)}",
        f"From: {_clean(finding['from'])}",
        f"Subject: {_clean(finding['subject'])[:200]}",
        f"Received: {_clean(finding['received_at'])}",
        f"Score: {finding['score']}",
    ]
    if finding["mitre"]:
        lines.append("MITRE ATT&CK: " + ", ".join(finding["mitre"]))
    lines.append("Why:")
    lines.extend(f"- {_clean(reason)}" for reason in finding["reasons"])
    lines.append(SUGGESTED_LURE_ACTION)
    if finding.get("web_link"):
        lines.append(f"Open in Outlook: {finding['web_link']}")
    return "\n".join(lines)


def format_deleted_rules_alert(rule_names, mailbox):
    return "\n".join([
        "[LOW] Inbox rules deleted",
        f"Mailbox: {_clean(mailbox)}",
        "Rules: " + ", ".join(_clean(name) for name in rule_names),
        "Attackers sometimes delete their rules to cover tracks. Confirm with the owner.",
    ])

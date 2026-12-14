# MITRE ATT&CK mapping

| Technique | Name | What this tool checks |
|---|---|---|
| T1114.003 | Email Collection: Email Forwarding Rule | Inbox rules with forwardTo, redirectTo or forwardAsAttachmentTo. External domain scores higher. |
| T1564.008 | Hide Artifacts: Email Hiding Rules | Inbox rules that delete, mark as read, or move mail to RSS Feeds, Archive, Deleted Items, Junk Email, Conversation History. Extra score for payment or security keywords and names like "." |
| T1566 | Phishing | Emails asking for new bank details or gift cards. |
| T1656 | Impersonation | Reply-To domain differs from From, or Sender differs from From. |

## Scoring

### Inbox rules

| Signal | Points |
|---|---|
| Forwards to an external domain | 6 |
| Forwards inside the same domain | 3 |
| Deletes mail | 4 |
| Moves mail to a rarely checked folder | 4 |
| Filters on sensitive words | 3 |
| Marks mail as read | 2 |
| Suspicious name | 2 |
| Stops other rules (with another signal) | 1 |
| Rule is disabled | minus 2 |

### Emails

| Signal | Points |
|---|---|
| New or changed bank details | 4 |
| Gift cards | 4 |
| Reply-To domain mismatch | 3 |
| Sender is not From | 2 |
| Secrecy or email-only contact | 2 |
| Finance words | 1 |
| Urgency | 1 |

Urgency and secrecy count only when the email also mentions money or has a header red flag.

### Severity

| Score | Severity |
|---|---|
| 0 | info |
| 1 to 2 | low |
| 3 to 4 | medium (alert) |
| 5 to 7 | high (alert) |
| 8 or more | critical (alert) |

## How an analyst should respond

1. Confirm with the mailbox owner whether they made the rule.
2. If not: disable the rule, reset the password, revoke all sessions, check MFA methods.
3. Review sign-in logs for the account (unusual country, IP, or device).
4. Search for other mailboxes with the same rule or the same forwarding address.
5. For a payment lure: do not pay, verify by phone using a number you already have, report it.

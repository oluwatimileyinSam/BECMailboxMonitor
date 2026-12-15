# BEC Mailbox Monitor

[![tests](https://github.com/oluwatimileyinSam/BECMailboxMonitor/actions/workflows/tests.yml/badge.svg)](https://github.com/oluwatimileyinSam/BECMailboxMonitor/actions)

A read-only Python tool that watches a Microsoft 365 or Outlook.com mailbox for signs of **Business Email Compromise (BEC)** and sends alerts to Telegram.

BEC is the fraud where an attacker takes over (or imitates) a mailbox and tricks a company into paying money to the wrong bank account. It usually has no malware, so normal email filters often miss it.

## What it detects

**1. Malicious inbox rules (after an account takeover)**

| Sign | Why attackers do it | MITRE ATT&CK |
|---|---|---|
| Rule forwards or redirects mail, especially to an outside domain | Quietly copy the victim's mail | T1114.003 Email Forwarding Rule |
| Rule deletes mail, marks it read, or moves it to RSS Feeds, Archive, Deleted Items | Hide replies and security warnings from the owner | T1564.008 Email Hiding Rules |
| Rule filters on words like invoice, payment, bank, password, hacked | Target payment threads and hide "was this you?" emails | T1564.008 |
| Rule name like `.` or `..` | Make the rule easy to miss | T1564.008 |

It also reports **new**, **changed** and **deleted** rules between scans.

**2. BEC payment lure emails**

| Sign | MITRE ATT&CK |
|---|---|
| Asks to pay to new or changed bank details | T1566 Phishing |
| Asks for gift cards | T1566 Phishing |
| Reply-To domain is different from the From domain | T1656 Impersonation |
| Sender is not the same as From (sent on behalf) | T1656 Impersonation |
| Urgency and secrecy ("today", "I am in a meeting, reply by email") | Raises the score |

Each finding gets a score, a severity (low, medium, high, critical), the reasons, the MITRE technique IDs, and suggested next steps for the analyst.

## Try it without a mailbox

```bash
git clone https://github.com/oluwatimileyinSam/BECMailboxMonitor.git
cd BECMailboxMonitor
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 bec_monitor.py demo
```

`demo` runs both detectors on the fake data in `samples/`. No sign-in needed.

## Example alert

![Demo output](docs/images/demo_output.png)

```
[CRITICAL] Suspicious inbox rule (new)
Mailbox: finance@contoso.example
Rule: .
Score: 18
MITRE ATT&CK: T1114.003 Email Forwarding Rule, T1564.008 Email Hiding Rules
Why:
- Forwards mail to an external address: accounts.payable@outlook-mail.example
- Moves mail to a rarely checked folder: RSS Feeds
- Marks matching mail as read
- Filters on sensitive words: invoice, payment, transfer, wire
- Suspicious rule name: '.'
- Stops other rules from processing the mail
Next steps: confirm with the mailbox owner, disable the rule, reset the password, revoke sessions, and review sign-in logs.
```

## Use it on a real mailbox

### 1. Register an app in Microsoft Entra ID

1. Go to the Microsoft Entra admin center, then **App registrations**, then **New registration**.
2. Supported account types: **Accounts in any organizational directory and personal Microsoft accounts**.
3. Redirect URI: choose **Public client/native (mobile & desktop)** and enter `http://localhost`.
4. Open **API permissions**, add **Microsoft Graph**, **Delegated**: `User.Read`, `Mail.Read`, `MailboxSettings.Read`.
5. Copy the **Application (client) ID**.

No client secret is needed. The tool uses the sign-in flow for desktop apps (PKCE).

### 2. Configure

```bash
cp .env.example .env
open -t .env
```

Paste your client ID after `MICROSOFT_CLIENT_ID=` and save.

### 3. Run

```bash
python3 bec_monitor.py connect          # sign in (opens the browser)
python3 bec_monitor.py telegram-setup   # optional: alerts to Telegram
python3 bec_monitor.py scan             # check once
python3 bec_monitor.py watch            # check every 5 minutes
python3 bec_monitor.py history          # last 20 alerts
```

Add `--no-telegram` to `scan` or `watch` to print alerts only.

## Run the tests

```bash
python3 -m unittest discover -s tests -t . -v
```

## How it works

```
bec_monitor.py      command line, scan loop
auth.py             Microsoft sign-in (MSAL), token cache in the OS keychain
graph_client.py     read-only Microsoft Graph calls (inbox messages, inbox rules)
rule_detector.py    scores inbox rules (T1114.003, T1564.008)
lure_detector.py    scores emails for BEC payment lures (T1566, T1656)
database.py         SQLite: known rules, sent alerts, last scan time
alerts.py           alert text
telegram_client.py  Telegram delivery, bot token in the OS keychain
```

## Security design

- **Read-only.** Scopes are `User.Read`, `Mail.Read`, `MailboxSettings.Read`. It never sends, moves or deletes mail and never changes rules.
- **No secrets in the repo.** The Microsoft sign-in and the Telegram bot token are stored in the OS keychain (macOS Keychain, Windows Credential Manager). `.env` only holds the client ID and chat ID, and it is git-ignored.
- **Token only goes to Microsoft.** Every Graph URL, including paging links, is checked to be `https://graph.microsoft.com/v1.0/` before the token is sent.
- **Data stays outside the repo.** The SQLite database lives in the user's app data folder with owner-only permissions.
- **No duplicate alerts.** Each alert is stored once it is delivered. If Telegram fails, it is retried on the next scan.

## Limits

- Inbox rules only. Mailbox-level forwarding set by an admin (`ForwardingSmtpAddress`) and transport rules are not visible through this Graph API. Check those in Exchange admin or with PowerShell.
- The lure detector uses keyword and header checks, so it will miss well written lures and flag some real emails. Treat alerts as leads for an analyst, not verdicts.
- One mailbox per sign-in, delegated access only.

## Background

This started as a personal finance-mailbox alert app. This repo is the security part, rebuilt as a BEC detection tool.

Related: [PhishingEmailAnalyzer](https://github.com/oluwatimileyinSam/PhishingEmailAnalyzer) has a simpler mailbox watcher that reports rule changes. This repo goes further for BEC: it scores each rule, maps it to MITRE ATT&CK, and also checks emails for payment lures.

## License

MIT

"""BEC Mailbox Monitor: watch a Microsoft 365 / Outlook mailbox for
Business Email Compromise signs and alert on Telegram.

Commands:
  python3 bec_monitor.py demo            Run the detectors on the sample data (no sign-in)
  python3 bec_monitor.py connect         Sign in to a Microsoft mailbox
  python3 bec_monitor.py accounts        List signed-in mailboxes
  python3 bec_monitor.py telegram-setup  Save a Telegram bot token and chat
  python3 bec_monitor.py scan            Check every mailbox once
  python3 bec_monitor.py watch           Check every few minutes until Ctrl+C
  python3 bec_monitor.py history         Show the last 20 alerts
"""

import argparse
import getpass
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import config
from alerts import format_deleted_rules_alert, format_lure_alert, format_rule_alert
from lure_detector import analyze_message
from rule_detector import analyze_rule, is_alert_worthy


LOGGER = logging.getLogger("bec_monitor")
SAMPLES = Path(__file__).resolve().parent / "samples"


# ---------- helpers ----------

def make_auth():
    from auth import MicrosoftAuth

    client_id, authority = config.microsoft_settings()
    return MicrosoftAuth(client_id, authority)


def make_telegram(use_telegram):
    """Return a Telegram client, or None to print alerts only."""
    if not use_telegram:
        return None

    from telegram_client import TelegramClient, TelegramError

    chat_id = config.telegram_chat_id()
    if not chat_id:
        print("Telegram not set up. Alerts will only print here.")
        return None
    try:
        return TelegramClient(chat_id)
    except TelegramError as exc:
        print(f"Telegram not available: {exc} Alerts will only print here.")
        return None


def deliver(text, telegram):
    """Print the alert and send it to Telegram. Return True if it was delivered."""
    print("\n" + text + "\n")
    if telegram is None:
        return True

    from telegram_client import TelegramError

    try:
        telegram.send_message(text)
        return True
    except TelegramError as exc:
        LOGGER.error("Telegram delivery failed: %s. Will retry next scan.", exc)
        return False


# ---------- scanning ----------

def scan_rules(graph, database, account, account_id, mailbox, telegram):
    rules = graph.get_inbox_rules(account)

    folder_names = {}
    for rule in rules:
        folder_id = (rule.get("actions") or {}).get("moveToFolder")
        if folder_id and folder_id not in folder_names:
            folder_names[folder_id] = graph.get_folder_name(account, folder_id)

    alerts_sent = 0
    for rule in rules:
        finding = analyze_rule(rule, mailbox, folder_names)
        status = database.rule_status(account_id, finding["rule_id"], finding["fingerprint"])
        database.save_rule(account_id, finding)

        if status != "unchanged":
            LOGGER.info("Rule '%s' is %s (%s).", finding["rule_name"], status, finding["severity"])

        if not is_alert_worthy(finding):
            continue

        alert_key = f"rule:{finding['rule_id']}:{finding['fingerprint']}"
        if database.alert_exists(account_id, alert_key):
            continue

        text = format_rule_alert(finding, mailbox, status)
        if deliver(text, telegram):
            database.record_alert(
                account_id, alert_key, "inbox_rule", finding["severity"],
                f"Rule: {finding['rule_name']}",
            )
            alerts_sent += 1

    removed = database.forget_missing_rules(account_id, {rule.get("id") for rule in rules})
    if removed:
        deliver(format_deleted_rules_alert(removed, mailbox), telegram)

    return len(rules), alerts_sent


def scan_messages(graph, database, account, account_id, mailbox, telegram):
    scan_started = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    since = database.last_message_scan(account_id)

    # First run looks back 2 days. After that, only new mail.
    messages = graph.fetch_inbox_messages(account, since=since, days=2)

    alerts_sent = 0
    for message in messages:
        finding = analyze_message(message)
        if finding["severity"] not in ("medium", "high", "critical"):
            continue

        alert_key = f"msg:{finding['message_id']}"
        if database.alert_exists(account_id, alert_key):
            continue

        if deliver(format_lure_alert(finding, mailbox), telegram):
            database.record_alert(
                account_id, alert_key, "bec_lure", finding["severity"],
                f"Email: {finding['subject'][:120]}",
            )
            alerts_sent += 1

    database.save_message_scan(account_id, scan_started)
    return len(messages), alerts_sent


def scan_once(auth, graph, database, telegram):
    from auth import AuthenticationError
    from graph_client import GraphAPIError

    accounts = auth.accounts()
    if not accounts:
        print("No mailbox connected. Run: python3 bec_monitor.py connect")
        return

    for account in accounts:
        mailbox = account.get("username") or "unknown mailbox"
        account_id = account.get("home_account_id") or mailbox
        try:
            rule_count, rule_alerts = scan_rules(
                graph, database, account, account_id, mailbox, telegram
            )
            message_count, lure_alerts = scan_messages(
                graph, database, account, account_id, mailbox, telegram
            )
        except (AuthenticationError, GraphAPIError) as exc:
            LOGGER.error("%s: %s", mailbox, exc)
            continue

        LOGGER.info(
            "%s: %s rules checked, %s emails checked, %s alerts sent.",
            mailbox, rule_count, message_count, rule_alerts + lure_alerts,
        )


# ---------- commands ----------

def command_demo(_args):
    """Run both detectors on the sample files. No sign-in needed."""
    rules_sample = json.loads((SAMPLES / "inbox_rules.json").read_text(encoding="utf-8"))
    mailbox = rules_sample["mailbox"]

    print("=== Inbox rules ===")
    for rule in rules_sample["rules"]:
        finding = analyze_rule(rule, mailbox, rules_sample["folders"])
        if is_alert_worthy(finding):
            print("\n" + format_rule_alert(finding, mailbox, "new") + "\n")
        else:
            print(f"OK   {finding['rule_name']} ({finding['severity']})")

    print("\n=== Emails ===")
    messages = json.loads((SAMPLES / "messages.json").read_text(encoding="utf-8"))
    for message in messages:
        finding = analyze_message(message)
        if finding["severity"] in ("medium", "high", "critical"):
            print("\n" + format_lure_alert(finding, mailbox) + "\n")
        else:
            print(f"OK   {finding['subject']} ({finding['severity']})")


def command_connect(_args):
    result = make_auth().connect()
    claims = result.get("id_token_claims") or {}
    print(f"Connected: {claims.get('preferred_username', 'mailbox')}")


def command_accounts(_args):
    accounts = make_auth().accounts()
    if not accounts:
        print("No mailbox connected.")
    for account in accounts:
        print(account.get("username"))


def command_telegram_setup(_args):
    from telegram_client import TelegramClient

    print("1. In Telegram, open @BotFather, send /newbot and copy the token.")
    token = getpass.getpass("2. Paste the bot token (hidden): ")
    TelegramClient.save_token(token)

    client = TelegramClient(bot_token=token)
    bot = client.test_connection()
    print(f"Token works for bot @{bot.get('username')}. Saved to the OS keychain.")

    input("3. Open your bot in Telegram, press Start, send 'hi', then press Enter here.")
    chats = client.recent_chats()
    if not chats:
        print("No chat found. Send the bot a message and run this again.")
        return 1

    chat_ids = list(chats)
    for number, chat_id in enumerate(chat_ids, start=1):
        print(f"  {number}. {chats[chat_id]} ({chat_id})")
    choice = input("Pick a chat number [1]: ").strip() or "1"
    chat_id = chat_ids[int(choice) - 1]

    config.save_setting("TELEGRAM_CHAT_ID", chat_id)
    TelegramClient(chat_id, bot_token=token).send_message(
        "BEC Mailbox Monitor is connected. Alerts will arrive here."
    )
    print("Saved TELEGRAM_CHAT_ID to .env and sent a test message.")
    return 0


def command_scan(args, loop=False):
    from database import MonitorDatabase
    from graph_client import GraphClient

    auth = make_auth()
    graph = GraphClient(auth)
    database = MonitorDatabase(config.database_path())
    telegram = make_telegram(not args.no_telegram)

    if not loop:
        scan_once(auth, graph, database, telegram)
        return 0

    interval = config.scan_interval_seconds()
    print(f"Watching. Checking every {interval} seconds. Press Ctrl+C to stop.")
    try:
        while True:
            scan_once(auth, graph, database, telegram)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


def command_history(_args):
    from database import MonitorDatabase

    alerts = MonitorDatabase(config.database_path()).recent_alerts()
    if not alerts:
        print("No alerts yet.")
    for alert in alerts:
        print(f"{alert['created_at']}  {alert['severity']:<8}  {alert['title']}")


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    parser = argparse.ArgumentParser(description="Detect BEC inbox rules and payment lures.")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("demo", help="run on sample data, no sign-in")
    commands.add_parser("connect", help="sign in to a mailbox")
    commands.add_parser("accounts", help="list connected mailboxes")
    commands.add_parser("telegram-setup", help="save Telegram bot token and chat")
    for name in ("scan", "watch"):
        sub = commands.add_parser(name, help=f"{name} connected mailboxes")
        sub.add_argument("--no-telegram", action="store_true", help="print alerts only")
    commands.add_parser("history", help="show recent alerts")

    args = parser.parse_args()

    try:
        if args.command == "demo":
            return command_demo(args)
        if args.command == "connect":
            return command_connect(args)
        if args.command == "accounts":
            return command_accounts(args)
        if args.command == "telegram-setup":
            return command_telegram_setup(args)
        if args.command == "scan":
            return command_scan(args)
        if args.command == "watch":
            return command_scan(args, loop=True)
        if args.command == "history":
            return command_history(args)
    except Exception as exc:  # show a clean message, not a stack trace
        LOGGER.debug("Command failed", exc_info=True)
        print(f"Error: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

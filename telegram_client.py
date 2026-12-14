"""Send alerts to Telegram. The bot token is kept in the OS keychain."""

import re

import keyring
import requests


KEYRING_SERVICE = "BECMailboxMonitor.Telegram"
KEYRING_USERNAME = "BotToken"
TELEGRAM_API = "https://api.telegram.org"
BOT_TOKEN_RE = re.compile(r"^\d{5,}:[A-Za-z0-9_-]{20,}$")
MAX_MESSAGE_LENGTH = 4096


class TelegramError(Exception):
    """A Telegram problem that is safe to show (never includes the token)."""


class TelegramClient:
    def __init__(self, chat_id=None, bot_token=None, timeout=20):
        self.chat_id = str(chat_id).strip() if chat_id else None
        self.timeout = timeout
        self.session = requests.Session()

        if bot_token is None:
            try:
                bot_token = keyring.get_password(KEYRING_SERVICE, KEYRING_USERNAME)
            except Exception:
                raise TelegramError("Could not read the bot token from the OS keychain.") from None

        self.bot_token = self.validate_token(bot_token)

    @staticmethod
    def validate_token(bot_token):
        token = (bot_token or "").strip()
        if not BOT_TOKEN_RE.fullmatch(token):
            raise TelegramError(
                "No valid bot token saved. Run: python3 bec_monitor.py telegram-setup"
            )
        return token

    @classmethod
    def save_token(cls, bot_token):
        token = cls.validate_token(bot_token)
        try:
            keyring.set_password(KEYRING_SERVICE, KEYRING_USERNAME, token)
        except Exception:
            raise TelegramError("Could not save the bot token to the OS keychain.") from None

    def test_connection(self):
        """Return the bot's own details if the token works."""
        return self._request("getMe", {})

    def recent_chats(self):
        """List chats that have messaged the bot, so the user can pick one."""
        updates = self._request("getUpdates", {"limit": 100, "timeout": 0})
        chats = {}
        for update in updates or []:
            message = update.get("message") or update.get("channel_post") or {}
            chat = message.get("chat") or {}
            if chat.get("id") is None:
                continue
            chats[str(chat["id"])] = (
                chat.get("title") or chat.get("username")
                or chat.get("first_name") or "Telegram chat"
            )
        return chats

    def send_message(self, text):
        if not self.chat_id:
            raise TelegramError("TELEGRAM_CHAT_ID is not set in .env.")
        if len(text) > MAX_MESSAGE_LENGTH:
            text = text[: MAX_MESSAGE_LENGTH - 1] + "…"
        return self._request(
            "sendMessage",
            {"chat_id": self.chat_id, "text": text, "disable_web_page_preview": True},
        )

    def _request(self, method, payload):
        url = f"{TELEGRAM_API}/bot{self.bot_token}/{method}"
        try:
            response = self.session.post(
                url, json=payload, timeout=self.timeout, allow_redirects=False
            )
        except requests.RequestException:
            # "from None" hides the URL, which contains the token.
            raise TelegramError("Could not connect to Telegram.") from None

        if response.status_code != 200:
            raise TelegramError(f"Telegram returned HTTP {response.status_code}.")

        try:
            result = response.json()
        except ValueError:
            raise TelegramError("Telegram returned an unreadable response.") from None

        if not result.get("ok"):
            raise TelegramError("Telegram rejected the request. Check the bot and chat.")
        return result.get("result")

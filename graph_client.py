"""Read-only Microsoft Graph client for inbox messages and inbox rules."""

import logging
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlparse

import requests


LOGGER = logging.getLogger(__name__)

GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"
PAGE_SIZE = 50

MESSAGE_FIELDS = ",".join([
    "id",
    "subject",
    "from",
    "sender",
    "replyTo",
    "toRecipients",
    "receivedDateTime",
    "bodyPreview",
    "body",
    "internetMessageId",
    "webLink",
])


class GraphAPIError(Exception):
    """A Microsoft Graph request failed."""


class GraphClient:
    def __init__(self, authentication, timeout=30):
        self.authentication = authentication
        self.timeout = timeout
        self.session = requests.Session()

    # ---------- messages ----------

    def fetch_inbox_messages(self, account, since=None, days=2, limit=500):
        """Return Inbox messages received after `since` (or the last `days`)."""
        if since is None:
            since = datetime.now(timezone.utc) - timedelta(days=days)

        params = {
            "$top": PAGE_SIZE,
            "$select": MESSAGE_FIELDS,
            "$filter": f"receivedDateTime ge {self._format_utc(since)}",
            "$orderby": "receivedDateTime desc",
        }
        headers = {"Prefer": 'outlook.body-content-type="text"'}

        return self._get_all(
            account,
            f"{GRAPH_BASE_URL}/me/mailFolders/inbox/messages",
            params=params,
            extra_headers=headers,
            limit=limit,
        )

    # ---------- inbox rules ----------

    def get_inbox_rules(self, account):
        """Return every inbox rule in the signed-in mailbox."""
        return self._get_all(
            account,
            f"{GRAPH_BASE_URL}/me/mailFolders/inbox/messageRules",
        )

    def get_folder_name(self, account, folder_id):
        """Turn a folder ID from a 'move to folder' rule into its display name."""
        if not folder_id:
            return None

        url = f"{GRAPH_BASE_URL}/me/mailFolders/{quote(str(folder_id), safe='')}"
        try:
            data = self._get_json(account, url, params={"$select": "displayName"})
        except GraphAPIError:
            LOGGER.warning("Could not read the name of a rule's target folder.")
            return None
        return data.get("displayName")

    # ---------- shared helpers ----------

    def _headers(self, account, extra_headers=None):
        token = self.authentication.acquire_for(account).get("access_token")
        if not token:
            raise GraphAPIError("Microsoft did not return an access token.")

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }
        headers.update(extra_headers or {})
        return headers

    def _get_json(self, account, url, params=None, extra_headers=None):
        self._validate_graph_url(url)

        try:
            response = self.session.get(
                url,
                headers=self._headers(account, extra_headers),
                params=params,
                timeout=self.timeout,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            raise GraphAPIError("Could not reach Microsoft Graph.") from exc

        if response.status_code == 403:
            raise GraphAPIError(
                "Microsoft Graph said 403 Forbidden. Check that the app "
                "registration has the Mail.Read and MailboxSettings.Read "
                "permissions, then run: python3 bec_monitor.py connect"
            )
        if response.status_code != 200:
            raise GraphAPIError(
                f"Microsoft Graph returned HTTP {response.status_code}."
            )

        try:
            return response.json()
        except ValueError as exc:
            raise GraphAPIError("Microsoft Graph returned unreadable data.") from exc

    def _get_all(self, account, url, params=None, extra_headers=None, limit=None):
        """Follow @odata.nextLink pages until done or the limit is reached."""
        results = []
        next_url = url
        next_params = params

        while next_url and (limit is None or len(results) < limit):
            page = self._get_json(account, next_url, next_params, extra_headers)
            items = page.get("value")
            if not isinstance(items, list):
                raise GraphAPIError("Microsoft Graph returned an unexpected list.")

            results.extend(items)
            next_url = page.get("@odata.nextLink")
            next_params = None

        return results[:limit] if limit else results

    @staticmethod
    def _format_utc(value):
        if isinstance(value, str):
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return (
            value.astimezone(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )

    @staticmethod
    def _validate_graph_url(url):
        """Only ever send the token to graph.microsoft.com over HTTPS."""
        parsed = urlparse(url)
        if (
            parsed.scheme != "https"
            or parsed.hostname != "graph.microsoft.com"
            or not parsed.path.startswith("/v1.0/")
        ):
            raise GraphAPIError("Refusing to call a non-Graph URL.")

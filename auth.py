"""Microsoft sign-in with MSAL. Tokens are kept in the OS keychain."""

import logging

import keyring
import msal


LOGGER = logging.getLogger(__name__)

KEYRING_SERVICE = "BECMailboxMonitor"
KEYRING_USERNAME = "MicrosoftTokenCache"

# Read-only scopes. The tool never sends, moves or deletes mail.
# MailboxSettings.Read is needed to list inbox rules.
SCOPES = ["User.Read", "Mail.Read", "MailboxSettings.Read"]


class AuthenticationError(Exception):
    """A sign-in problem that is safe to show to the user."""


class MicrosoftAuth:
    def __init__(self, client_id, authority):
        if not client_id:
            raise AuthenticationError("The Microsoft client ID is not configured.")

        self.cache = msal.SerializableTokenCache()

        try:
            saved_cache = keyring.get_password(KEYRING_SERVICE, KEYRING_USERNAME)
        except Exception as exc:
            raise AuthenticationError(
                "Could not read the saved sign-in from the OS keychain."
            ) from exc

        if saved_cache:
            self.cache.deserialize(saved_cache)

        self.client = msal.PublicClientApplication(
            client_id=client_id,
            authority=authority,
            token_cache=self.cache,
        )

    def accounts(self):
        """Return the Microsoft accounts that have signed in on this machine."""
        return self.client.get_accounts()

    def connect(self):
        """Open the browser so the user can sign in (PKCE flow)."""
        result = self.client.acquire_token_interactive(
            scopes=SCOPES,
            prompt="select_account",
        )
        return self._check(result, "Microsoft sign-in failed")

    def acquire_for(self, account):
        """Get a token without opening a browser. Used by scan and watch."""
        result = self.client.acquire_token_silent(SCOPES, account=account)
        if not result:
            raise AuthenticationError(
                "Sign-in expired. Run: python3 bec_monitor.py connect"
            )
        return self._check(result, "Token renewal failed")

    def disconnect(self, home_account_id):
        """Remove one account from the local token cache."""
        for account in self.accounts():
            if account.get("home_account_id") == home_account_id:
                self.client.remove_account(account)
                self._save_cache()
                return True
        return False

    def _check(self, result, message):
        if "access_token" not in result:
            error_code = result.get("error", "unknown_error")
            LOGGER.warning("%s (%s)", message, error_code)
            description = result.get("error_description", error_code)
            raise AuthenticationError(f"{message}: {description}")

        self._save_cache()
        return result

    def _save_cache(self):
        if not self.cache.has_state_changed:
            return
        try:
            keyring.set_password(
                KEYRING_SERVICE,
                KEYRING_USERNAME,
                self.cache.serialize(),
            )
        except Exception as exc:
            raise AuthenticationError(
                "Could not save the sign-in to the OS keychain."
            ) from exc

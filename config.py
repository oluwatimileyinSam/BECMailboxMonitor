"""Load settings from environment variables or a local .env file."""

import os
import sys
from pathlib import Path


APP_NAME = "BECMailboxMonitor"
PROJECT_ROOT = Path(__file__).resolve().parent
ENV_PATH = PROJECT_ROOT / ".env"
DEFAULT_AUTHORITY = "https://login.microsoftonline.com/common"


def data_directory():
    """Return a private folder outside the repo for the database and logs."""
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_NAME

    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            return Path(local_app_data) / APP_NAME
        return Path.home() / "AppData" / "Local" / APP_NAME

    data_home = os.environ.get("XDG_DATA_HOME")
    if data_home:
        return Path(data_home) / APP_NAME
    return Path.home() / ".local" / "share" / APP_NAME


def database_path():
    return data_directory() / "bec_monitor.sqlite3"


def load_env_file(path=ENV_PATH):
    """Read simple KEY=value lines from the .env file."""
    values = {}

    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return values

    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()

        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]

        if key:
            values[key] = value

    return values


def setting(key, default=""):
    """Environment variables win over the .env file."""
    value = os.environ.get(key)
    if value is None:
        value = load_env_file().get(key, default)
    return str(value).strip()


def microsoft_settings():
    client_id = setting("MICROSOFT_CLIENT_ID")
    authority = setting("MICROSOFT_AUTHORITY", DEFAULT_AUTHORITY) or DEFAULT_AUTHORITY

    if not client_id or client_id.startswith("replace_with"):
        raise ValueError(
            "MICROSOFT_CLIENT_ID is not set. Copy .env.example to .env "
            "and add your app registration's client ID."
        )

    return client_id, authority


def telegram_chat_id():
    return setting("TELEGRAM_CHAT_ID")


def scan_interval_seconds(default=300):
    """Return the scan interval, kept between 60 and 3600 seconds."""
    try:
        interval = int(setting("SCAN_INTERVAL_SECONDS", str(default)))
    except ValueError:
        return default

    if not 60 <= interval <= 3600:
        return default
    return interval


def save_setting(key, value, path=ENV_PATH):
    """Add or update one KEY=value line in .env without touching the others."""
    path = Path(path)
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        lines = []

    updated = False
    for index, line in enumerate(lines):
        existing_key, separator, _ = line.strip().partition("=")
        if separator and existing_key.strip() == key:
            lines[index] = f"{key}={value}"
            updated = True
            break

    if not updated:
        lines.append(f"{key}={value}")

    temporary_path = path.with_name(f".{path.name}.tmp")
    temporary_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    if os.name != "nt":
        temporary_path.chmod(0o600)
    os.replace(temporary_path, path)

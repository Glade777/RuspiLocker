from __future__ import annotations

from pathlib import Path
from platformdirs import user_data_dir

APP_NAME = "PassLocker"
VAULT_FILENAME = "vault.pslckr"


def get_data_dir() -> Path:
    path = Path(user_data_dir(appname=APP_NAME, appauthor=False))
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_vault_path() -> Path:
    return get_data_dir() / VAULT_FILENAME
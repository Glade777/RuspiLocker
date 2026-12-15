from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import QObject, Qt, QThread, Signal, Slot

from locker_app._core import EntrySummary, TotpCode, VaultSession
from locker_app.core.security import KeychainSlotStore


class _VaultWorker(QThread):
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable[..., Any], *args: Any) -> None:
        super().__init__()
        self._fn = fn
        self._args = args

    def run(self) -> None:
        try:
            result = self._fn(*self._args)
        except Exception as exc:
            self.failed.emit(str(exc) or exc.__class__.__name__)
        else:
            self.succeeded.emit(result)


class VaultBridge(QObject):
    unlocked = Signal()
    locked = Signal()
    entries_changed = Signal()
    busy_changed = Signal(bool)
    error_occurred = Signal(str)

    def __init__(self, vault_path: Path, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.vault_path = vault_path
        self._session = VaultSession()
        self._workers: set[QThread] = set()

    def vault_exists(self) -> bool:
        return self.vault_path.exists()

    def is_unlocked(self) -> bool:
        return self._session.is_unlocked()

    def _start_worker(self, fn: Callable[..., Any], *args: Any) -> None:
        self.busy_changed.emit(True)
        worker = _VaultWorker(fn, *args)
        self._workers.add(worker)

        # Подключаем к @Slot-методам self — Qt выполнит их строго в главном GUI-потоке
        worker.succeeded.connect(self._on_unlock_succeeded, Qt.ConnectionType.QueuedConnection)
        worker.failed.connect(self._on_unlock_failed, Qt.ConnectionType.QueuedConnection)
        worker.finished.connect(self._on_worker_finished, Qt.ConnectionType.QueuedConnection)
        worker.start()

    @Slot(object)
    def _on_unlock_succeeded(self, _result: object) -> None:
        self.busy_changed.emit(False)
        self.unlocked.emit()
        self.entries_changed.emit()

    @Slot(str)
    def _on_unlock_failed(self, message: str) -> None:
        self.busy_changed.emit(False)
        self.error_occurred.emit(message)

    @Slot()
    def _on_worker_finished(self) -> None:
        worker = self.sender()
        if isinstance(worker, QThread):
            self._workers.discard(worker)
            worker.deleteLater()

    def create_vault_async(self, master_password: str) -> None:
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        self._start_worker(self._session.create_vault, str(self.vault_path), master_password)

    def unlock_async(self, master_password: str) -> None:
        self._start_worker(self._session.unlock, str(self.vault_path), master_password)

    def unlock_with_keychain_async(self) -> None:
        def _do_keychain_unlock() -> None:
            slot_key = KeychainSlotStore.load_slot_key()
            if not slot_key:
                raise RuntimeError("Quick-unlock key not found in system Keychain.")
            self._session.unlock_with_slot(str(self.vault_path), slot_key)

        self._start_worker(_do_keychain_unlock)

    def lock(self) -> None:
        self._session.lock()
        self.locked.emit()

    def enable_keychain_quick_unlock(self) -> bool:
        try:
            raw_kek = self._session.enable_biometric_unlock(str(self.vault_path))
            KeychainSlotStore.save_slot_key(bytes(raw_kek))
            return True
        except Exception:
            return False

    def list_entries(self) -> list[EntrySummary]:
        return self._session.list_entries()

    def get_password(self, entry_id: str) -> str:
        return self._session.get_password(entry_id)

    def get_notes(self, entry_id: str) -> str:
        return self._session.get_notes(entry_id)

    def get_totp_code(self, entry_id: str) -> TotpCode:
        return self._session.get_totp_code(entry_id)

    def generate_password(self, length: int, upper: bool, digits: bool, symbols: bool) -> str:
        return self._session.generate_password(length, upper, digits, symbols)

    def add_login(
        self,
        title: str,
        uris: list[str],
        username: str,
        password: str,
        totp_secret: str | None,
        notes: str,
    ) -> None:
        self._session.add_login(title, uris, username, password, totp_secret, notes)
        self.entries_changed.emit()

    def update_entry(
        self,
        entry_id: str,
        title: str,
        uris: list[str],
        username: str,
        password: str,
        totp_secret: str | None,
        notes: str,
    ) -> None:
        self._session.update_entry(entry_id, title, uris, username, password, totp_secret, notes)
        self.entries_changed.emit()

    def delete_entry(self, entry_id: str) -> None:
        self._session.delete_entry(entry_id)
        self.entries_changed.emit()
from __future__ import annotations

import base64
import hashlib
import keyring
from PySide6.QtCore import QEvent, QObject, QTimer, Signal
from PySide6.QtGui import QClipboard
from PySide6.QtWidgets import QApplication

KEYRING_SERVICE = "PassLocker.BiometricSlot"
DEFAULT_SLOT_ID = "os-keychain-primary"


class ClipboardGuard(QObject):
    """Копирует секрет в буфер обмена и затирает его через N секунд, если он не был перезаписан."""

    cleared = Signal()
    countdown_tick = Signal(int)

    def __init__(self, timeout_sec: int = 20, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._timeout_sec = timeout_sec
        self._remaining = 0
        self._secret_digest: bytes | None = None

        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._on_tick)

    def copy_secret(self, secret: str) -> None:
        if not secret:
            return
        clipboard = QApplication.clipboard()
        clipboard.setText(secret, QClipboard.Mode.Clipboard)
        self._secret_digest = hashlib.sha256(secret.encode("utf-8")).digest()
        self._remaining = self._timeout_sec
        self.countdown_tick.emit(self._remaining)
        self._timer.start()

    def clear_now(self) -> None:
        self._timer.stop()
        if self._secret_digest is not None:
            clipboard = QApplication.clipboard()
            current = clipboard.text(QClipboard.Mode.Clipboard)
            if hashlib.sha256(current.encode("utf-8")).digest() == self._secret_digest:
                clipboard.clear(QClipboard.Mode.Clipboard)
        self._secret_digest = None
        self._remaining = 0
        self.cleared.emit()

    def _on_tick(self) -> None:
        self._remaining -= 1
        if self._remaining <= 0:
            self.clear_now()
        else:
            self.countdown_tick.emit(self._remaining)


class InactivityWatcher(QObject):
    """Блокирует хранилище при отсутствии активности пользователя."""

    timed_out = Signal()

    _ACTIVITY_EVENTS = {
        QEvent.Type.MouseMove,
        QEvent.Type.MouseButtonPress,
        QEvent.Type.KeyPress,
        QEvent.Type.Wheel,
    }

    def __init__(self, idle_timeout_sec: int = 300, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(idle_timeout_sec * 1000)
        self._timer.timeout.connect(self.timed_out.emit)

    def start(self) -> None:
        self._timer.start()

    def stop(self) -> None:
        self._timer.stop()

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        if self._timer.isActive() and event.type() in self._ACTIVITY_EVENTS:
            self._timer.start()
        return super().eventFilter(watched, event)


class KeychainSlotStore:
    """Хранит 32-байтный ключ быстрого входа в системном хранилище ОС."""

    @staticmethod
    def save_slot_key(raw_key: bytes, slot_id: str = DEFAULT_SLOT_ID) -> bool:
        try:
            encoded = base64.b64encode(raw_key).decode("ascii")
            keyring.set_password(KEYRING_SERVICE, slot_id, encoded)
            return True
        except Exception:
            return False

    @staticmethod
    def load_slot_key(slot_id: str = DEFAULT_SLOT_ID) -> bytes | None:
        try:
            encoded = keyring.get_password(KEYRING_SERVICE, slot_id)
            if not encoded:
                return None
            raw = base64.b64decode(encoded)
            return raw if len(raw) == 32 else None
        except Exception:
            return None

    @staticmethod
    def has_slot_key(slot_id: str = DEFAULT_SLOT_ID) -> bool:
        return KeychainSlotStore.load_slot_key(slot_id) is not None
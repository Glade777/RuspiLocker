from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from locker_app.core.bridge import VaultBridge
from locker_app.core.security import KeychainSlotStore


class UnlockView(QWidget):
    def __init__(self, bridge: VaultBridge, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._bridge = bridge

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(12)
        layout.setContentsMargins(64, 48, 64, 48)

        self._title = QLabel()
        self._title.setStyleSheet("font-size: 20px; font-weight: 600;")
        self._title.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._subtitle = QLabel()
        self._subtitle.setStyleSheet("color: #666;")
        self._subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._subtitle.setWordWrap(True)

        self._pw_input = QLineEdit()
        self._pw_input.setEchoMode(QLineEdit.EchoMode.Password)
        self._pw_input.setPlaceholderText("Master password")
        self._pw_input.setMinimumWidth(320)
        self._pw_input.returnPressed.connect(self._on_submit)

        self._confirm_input = QLineEdit()
        self._confirm_input.setEchoMode(QLineEdit.EchoMode.Password)
        self._confirm_input.setPlaceholderText("Repeat master password")
        self._confirm_input.setMinimumWidth(320)
        self._confirm_input.returnPressed.connect(self._on_submit)

        self._submit_btn = QPushButton()
        self._submit_btn.setMinimumHeight(36)
        self._submit_btn.clicked.connect(self._on_submit)

        self._quick_btn = QPushButton("Enter through Keychain")
        self._quick_btn.setMinimumHeight(34)
        self._quick_btn.clicked.connect(self._bridge.unlock_with_keychain_async)

        self._status = QLabel()
        self._status.setStyleSheet("color: #c62828;")
        self._status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status.setWordWrap(True)

        layout.addWidget(self._title)
        layout.addWidget(self._subtitle)
        layout.addSpacing(8)
        layout.addWidget(self._pw_input)
        layout.addWidget(self._confirm_input)
        layout.addWidget(self._submit_btn)
        layout.addWidget(self._quick_btn)
        layout.addWidget(self._status)

        self._bridge.busy_changed.connect(self._set_busy)
        self._bridge.error_occurred.connect(self._show_error)
        self.refresh_mode()

    def refresh_mode(self) -> None:
        self._pw_input.clear()
        self._confirm_input.clear()
        self._status.clear()

        if self._bridge.vault_exists():
            self._title.setText("Vault is locked")
            self._subtitle.setText("Enter your master password to unlock.")
            self._confirm_input.hide()
            self._submit_btn.setText("Unlock")
            try:
                has_keychain = KeychainSlotStore.has_slot_key()
            except Exception:
                has_keychain = False
            self._quick_btn.setVisible(has_keychain)
        else:
            self._title.setText("Create new vault")
            self._subtitle.setText("Store your master password safely. It cannot be recovered.")
            self._confirm_input.show()
            self._submit_btn.setText("Create vault")
            self._quick_btn.hide()

        self._pw_input.setFocus()

    def _on_submit(self) -> None:
        pw = self._pw_input.text()
        if len(pw) < 8:
            self._show_error("At least 8 characters required.")
            return

        if not self._bridge.vault_exists():
            if pw != self._confirm_input.text():
                self._show_error("Passwords do not match.")
                return
            self._status.clear()
            QTimer.singleShot(0, lambda: self._bridge.create_vault_async(pw))
        else:
            self._status.clear()
            QTimer.singleShot(0, lambda: self._bridge.unlock_async(pw))

    def _set_busy(self, busy: bool) -> None:
        self._pw_input.setEnabled(not busy)
        self._confirm_input.setEnabled(not busy)
        self._submit_btn.setEnabled(not busy)
        self._quick_btn.setEnabled(not busy)
        if busy:
            self._status.setStyleSheet("color: #555;")
            self._status.setText("Wait...")

    def _show_error(self, message: str) -> None:
        self._status.setStyleSheet("color: #c62828;")
        self._status.setText(message)
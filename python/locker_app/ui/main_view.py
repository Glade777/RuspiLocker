from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from locker_app._core import EntrySummary
from locker_app.core.bridge import VaultBridge
from locker_app.core.security import ClipboardGuard


class EntryEditorDialog(QDialog):
    """Dialog for creating and editing a vault entry."""

    def __init__(
        self,
        bridge: VaultBridge,
        entry: EntrySummary | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._bridge = bridge
        self._entry = entry
        self.setWindowTitle("Edit Entry" if entry else "New Entry")
        self.setMinimumWidth(420)

        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.title_edit = QLineEdit()
        self.title_edit.setPlaceholderText("e.g., GitHub")

        self.uri_edit = QLineEdit()
        self.uri_edit.setPlaceholderText("https://github.com")

        self.user_edit = QLineEdit()
        self.user_edit.setPlaceholderText("user@example.com")

        pw_row = QHBoxLayout()
        self.pw_edit = QLineEdit()
        gen_btn = QPushButton("Generate")
        gen_btn.clicked.connect(self._generate_pw)
        pw_row.addWidget(self.pw_edit)
        pw_row.addWidget(gen_btn)

        self.totp_edit = QLineEdit()
        self.totp_edit.setPlaceholderText("Base32 key or otpauth://... (optional)")

        self.notes_edit = QTextEdit()
        self.notes_edit.setMaximumHeight(90)

        form.addRow("Title:", self.title_edit)
        form.addRow("Website (URI):", self.uri_edit)
        form.addRow("Username:", self.user_edit)
        form.addRow("Password:", pw_row)
        form.addRow("2FA (TOTP):", self.totp_edit)
        form.addRow("Notes:", self.notes_edit)
        layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._validate_and_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        if entry is not None:
            self.title_edit.setText(entry.title)
            self.uri_edit.setText(", ".join(entry.uris))
            self.user_edit.setText(entry.username)
            if entry.has_password:
                self.pw_edit.setText(self._bridge.get_password(entry.id))
            self.notes_edit.setPlainText(self._bridge.get_notes(entry.id))
            if entry.has_totp:
                self.totp_edit.setPlaceholderText("Leave blank to keep existing 2FA key")
        else:
            self._generate_pw()

    def _generate_pw(self) -> None:
        self.pw_edit.setText(self._bridge.generate_password(20, True, True, True))

    def _validate_and_accept(self) -> None:
        if not self.title_edit.text().strip():
            QMessageBox.warning(self, "Validation", "Please enter an entry title.")
            return
        self.accept()


class MainView(QWidget):
    def __init__(
        self,
        bridge: VaultBridge,
        clipboard: ClipboardGuard,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._bridge = bridge
        self._clipboard = clipboard
        self._entries: list[EntrySummary] = []

        self._totp_timer = QTimer(self)
        self._totp_timer.setInterval(1000)
        self._totp_timer.timeout.connect(self._refresh_totp_display)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(10)

        # Top bar
        top_bar = QHBoxLayout()
        self._search = QLineEdit()
        self._search.setPlaceholderText("Search by title, username, or domain...")
        self._search.textChanged.connect(self._render_list)

        add_btn = QPushButton("+ Entry")
        add_btn.clicked.connect(self._on_add_entry)

        keychain_btn = QPushButton("Keychain")
        keychain_btn.setToolTip("Save quick-unlock key to system Keychain")
        keychain_btn.clicked.connect(self._on_enable_keychain)

        lock_btn = QPushButton("Lock")
        lock_btn.clicked.connect(self._bridge.lock)

        top_bar.addWidget(self._search, stretch=1)
        top_bar.addWidget(add_btn)
        top_bar.addWidget(keychain_btn)
        top_bar.addWidget(lock_btn)

        # Entry list
        self._list = QListWidget()
        self._list.currentRowChanged.connect(self._on_selection_changed)
        self._list.itemDoubleClicked.connect(lambda _: self._on_edit_entry())

        # Action bar for the selected entry
        detail_bar = QHBoxLayout()
        self._selected_label = QLabel("Select an entry")

        self._totp_label = QLabel("")
        self._totp_label.setStyleSheet("font-weight: 600; color: #1565c0;")

        self._copy_pw_btn = QPushButton("Copy Password")
        self._copy_pw_btn.setEnabled(False)
        self._copy_pw_btn.clicked.connect(self._on_copy_password)

        self._copy_totp_btn = QPushButton("Copy 2FA")
        self._copy_totp_btn.setEnabled(False)
        self._copy_totp_btn.clicked.connect(self._on_copy_totp)

        self._edit_btn = QPushButton("Edit")
        self._edit_btn.setEnabled(False)
        self._edit_btn.clicked.connect(self._on_edit_entry)

        self._delete_btn = QPushButton("Delete")
        self._delete_btn.setEnabled(False)
        self._delete_btn.clicked.connect(self._on_delete)

        detail_bar.addWidget(self._selected_label, stretch=1)
        detail_bar.addWidget(self._totp_label)
        detail_bar.addWidget(self._copy_pw_btn)
        detail_bar.addWidget(self._copy_totp_btn)
        detail_bar.addWidget(self._edit_btn)
        detail_bar.addWidget(self._delete_btn)

        # Status bar
        self._status_bar = QLabel("Vault unlocked. Secrets are isolated in Rust memory.")
        self._status_bar.setStyleSheet("color: #555; font-size: 12px;")

        root.addLayout(top_bar)
        root.addWidget(self._list, stretch=1)
        root.addLayout(detail_bar)
        root.addWidget(self._status_bar)

        self._bridge.entries_changed.connect(self.reload_entries)
        self._bridge.locked.connect(self._totp_timer.stop)
        self._clipboard.countdown_tick.connect(
            lambda sec: self._status_bar.setText(f"Secret in clipboard. Clearing in {sec}s...")
        )
        self._clipboard.cleared.connect(
            lambda: self._status_bar.setText("Clipboard cleared.")
        )

    def reload_entries(self) -> None:
        self._entries = self._bridge.list_entries()
        self._render_list()

    def _render_list(self) -> None:
        query = self._search.text().strip().lower()
        self._list.clear()

        for entry in self._entries:
            haystack = f"{entry.title} {entry.username} {' '.join(entry.uris)}".lower()
            if query and query not in haystack:
                continue

            badge = "[2FA]" if entry.has_totp else "[LOGIN]"
            uris_text = ", ".join(entry.uris)
            suffix = f"  ({uris_text})" if uris_text else ""
            item = QListWidgetItem(f"{badge}  {entry.title} — {entry.username}{suffix}")
            item.setData(Qt.ItemDataRole.UserRole, entry)
            self._list.addItem(item)

        self._on_selection_changed(self._list.currentRow())

    def _current_entry(self) -> EntrySummary | None:
        item = self._list.currentItem()
        if item is None:
            return None
        return item.data(Qt.ItemDataRole.UserRole)

    def _on_selection_changed(self, _row: int) -> None:
        entry = self._current_entry()
        if entry is None:
            self._totp_timer.stop()
            self._totp_label.clear()
            self._selected_label.setText("Select an entry")
            self._copy_pw_btn.setEnabled(False)
            self._copy_totp_btn.setEnabled(False)
            self._edit_btn.setEnabled(False)
            self._delete_btn.setEnabled(False)
            return

        self._selected_label.setText(f"{entry.title} ({entry.username})")
        self._copy_pw_btn.setEnabled(entry.has_password)
        self._edit_btn.setEnabled(True)
        self._delete_btn.setEnabled(True)

        if entry.has_totp:
            self._copy_totp_btn.setEnabled(True)
            self._refresh_totp_display()
            self._totp_timer.start()
        else:
            self._totp_timer.stop()
            self._totp_label.clear()
            self._copy_totp_btn.setEnabled(False)

    def _refresh_totp_display(self) -> None:
        entry = self._current_entry()
        if entry is None or not entry.has_totp or not self._bridge.is_unlocked():
            self._totp_timer.stop()
            self._totp_label.clear()
            return
        try:
            totp = self._bridge.get_totp_code(entry.id)
            formatted = f"{totp.code[:3]} {totp.code[3:]}"
            self._totp_label.setText(f"2FA: {formatted} ({totp.remaining_seconds}s)")
        except Exception as exc:
            self._totp_timer.stop()
            self._totp_label.setText(f"2FA error: {exc}")

    def _on_copy_password(self) -> None:
        entry = self._current_entry()
        if entry is None or not entry.has_password:
            return
        secret = self._bridge.get_password(entry.id)
        self._clipboard.copy_secret(secret)

    def _on_copy_totp(self) -> None:
        entry = self._current_entry()
        if entry is None or not entry.has_totp:
            return
        totp = self._bridge.get_totp_code(entry.id)
        self._clipboard.copy_secret(totp.code)

    def _on_add_entry(self) -> None:
        dlg = EntryEditorDialog(self._bridge, entry=None, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            uris = [u.strip() for u in dlg.uri_edit.text().split(",") if u.strip()]
            self._bridge.add_login(
                title=dlg.title_edit.text().strip(),
                uris=uris,
                username=dlg.user_edit.text().strip(),
                password=dlg.pw_edit.text(),
                totp_secret=dlg.totp_edit.text(),
                notes=dlg.notes_edit.toPlainText().strip(),
            )

    def _on_edit_entry(self) -> None:
        entry = self._current_entry()
        if entry is None:
            return
        dlg = EntryEditorDialog(self._bridge, entry=entry, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            uris = [u.strip() for u in dlg.uri_edit.text().split(",") if u.strip()]
            raw_totp = dlg.totp_edit.text().strip()
            totp_arg = raw_totp if raw_totp else None
            self._bridge.update_entry(
                entry_id=entry.id,
                title=dlg.title_edit.text().strip(),
                uris=uris,
                username=dlg.user_edit.text().strip(),
                password=dlg.pw_edit.text(),
                totp_secret=totp_arg,
                notes=dlg.notes_edit.toPlainText().strip(),
            )

    def _on_enable_keychain(self) -> None:
        if self._bridge.enable_keychain_quick_unlock():
            QMessageBox.information(self, "Keychain", "Quick-unlock slot saved to OS credential store.")
        else:
            QMessageBox.warning(
                self,
                "Keychain",
                "Failed to access system Keychain (in WSL without D-Bus, the secret service may be disabled).",
            )

    def _on_delete(self) -> None:
        entry = self._current_entry()
        if entry is None:
            return
        ans = QMessageBox.question(self, "Delete", f'Delete entry "{entry.title}"?')
        if ans == QMessageBox.StandardButton.Yes:
            self._bridge.delete_entry(entry.id)
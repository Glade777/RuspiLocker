from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QApplication, QMenu, QStyle, QSystemTrayIcon, QWidget


class TrayController(QSystemTrayIcon):
    show_requested = Signal()
    lock_requested = Signal()
    quit_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        icon = QApplication.style().standardIcon(QStyle.StandardPixmap.SP_VistaShield)
        if icon.isNull():
            icon = QApplication.style().standardIcon(QStyle.StandardPixmap.SP_DriveHDIcon)
        super().__init__(icon, parent)

        self.setToolTip("Rusp1Locker — Local Vault")

        menu = QMenu()
        open_action = QAction("Open", menu)
        open_action.triggered.connect(self.show_requested.emit)

        self._lock_action = QAction("Block now", menu)
        self._lock_action.triggered.connect(self.lock_requested.emit)

        quit_action = QAction("Exit", menu)
        quit_action.triggered.connect(self.quit_requested.emit)

        menu.addAction(open_action)
        menu.addAction(self._lock_action)
        menu.addSeparator()
        menu.addAction(quit_action)

        self.setContextMenu(menu)
        self.activated.connect(self._on_activated)

    def set_unlocked(self, unlocked: bool) -> None:
        self._lock_action.setEnabled(unlocked)
        state = "Unlocked" if unlocked else "Locked"
        self.setToolTip(f"PassLocker — {state}")

    def _on_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.show_requested.emit()
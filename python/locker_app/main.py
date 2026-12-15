from __future__ import annotations

import sys

from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QApplication, QMainWindow, QStackedWidget, QSystemTrayIcon

from locker_app.core.bridge import VaultBridge
from locker_app.core.paths import get_vault_path
from locker_app.core.security import ClipboardGuard, InactivityWatcher
from locker_app.ui.main_view import MainView
from locker_app.ui.tray import TrayController
from locker_app.ui.unlock_view import UnlockView


class LockerWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Rusp1Locker — Local Vault")
        self.resize(800, 540)

        self._bridge = VaultBridge(get_vault_path(), self)
        self._clipboard = ClipboardGuard(timeout_sec=20, parent=self)
        self._idle = InactivityWatcher(idle_timeout_sec=300, parent=self)

        self._stack = QStackedWidget()
        self._unlock_view = UnlockView(self._bridge, self)
        self._main_view = MainView(self._bridge, self._clipboard, self)

        self._stack.addWidget(self._unlock_view)
        self._stack.addWidget(self._main_view)
        self.setCentralWidget(self._stack)

        self._tray = TrayController(self)
        self._tray.show_requested.connect(self._restore_window)
        self._tray.lock_requested.connect(self._bridge.lock)
        self._tray.quit_requested.connect(QApplication.instance().quit)
        self._tray.set_unlocked(False)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self._tray.show()

        self._bridge.unlocked.connect(self._on_unlocked)
        self._bridge.locked.connect(self._on_locked)
        self._idle.timed_out.connect(self._bridge.lock)

        QApplication.instance().installEventFilter(self._idle)
        QApplication.instance().aboutToQuit.connect(self._on_quit)

    def _on_unlocked(self) -> None:
        self._stack.setCurrentWidget(self._main_view)
        self._tray.set_unlocked(True)
        self._idle.start()

    def _on_locked(self) -> None:
        self._idle.stop()
        self._clipboard.clear_now()
        self._tray.set_unlocked(False)
        self._unlock_view.refresh_mode()
        self._stack.setCurrentWidget(self._unlock_view)

    def _restore_window(self) -> None:
        self.showNormal()
        self.activateWindow()
        self.raise_()

    def closeEvent(self, event: QCloseEvent) -> None:
        if QSystemTrayIcon.isSystemTrayAvailable() and self._tray.isVisible():
            event.ignore()
            self.hide()
        else:
            event.accept()
            QApplication.instance().quit()

    def _on_quit(self) -> None:
        self._clipboard.clear_now()
        self._bridge.lock()


def main() -> int:
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(not QSystemTrayIcon.isSystemTrayAvailable())
    window = LockerWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
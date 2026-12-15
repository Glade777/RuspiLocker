# PassLocker

A local-first, cross-platform desktop password manager built with a **Rust cryptographic core** and a **Python (PySide6)** graphical interface. Secrets remain isolated in Rust memory and are encrypted at rest inside a portable `.pslckr` vault file.

## Features

- **Modern Cryptography:** Key derivation with **Argon2id** and authenticated encryption with **XChaCha20-Poly1305**.
- **Memory-Isolated Core:** Vault decryption, password generation, and 2FA code calculation are handled in native Rust (`PyO3` / `maturin`).
- **Multi-Slot Key Architecture:** Supports independent key slots in the vault header, enabling one-click **OS Keychain / Credential Manager** quick unlock without storing your master password.
- **Built-in 2FA (TOTP):** Live countdown timer and one-click code copying for TOTP secrets.
- **Clipboard Guard:** Automatically wipes copied passwords and 2FA codes from the system clipboard after a short timeout.
- **System Tray & Auto-Lock:** Quick lock controls and background tray support.

## Architecture

```text
pass-locker/
├── rust/                    # Rust crate: vault format, crypto, TOTP, PyO3 bindings
├── python/locker_app/       # PySide6 desktop GUI and async QThread bridge
│   ├── core/                # VaultBridge, platform paths, ClipboardGuard, Keychain store
│   ├── ui/                  # UnlockView, MainView, EntryEditorDialog, system tray
│   └── main.py              # Application entry point
├── .github/workflows/       # CI/CD build pipeline (GitHub Actions)
├── Cargo.toml               # Rust dependencies and workspace config
├── pyproject.toml           # Maturin build configuration
└── requirements.txt         # Python runtime dependencies
```

## Tech Stack

- **Core:** Rust, `PyO3`, `maturin`
- **Cryptography:** Argon2id, XChaCha20-Poly1305
- **GUI & OS Integration:** Python 3.12+, `PySide6`, `keyring`

## Building from Source

### Prerequisites

- [Rust toolchain](https://rustup.rs/) (`cargo`, `rustc`)
- Python 3.11+

### Local Setup

1. **Create and activate a virtual environment:**

   ```bash
   python -m venv .venv
   source .venv/bin/activate        # Linux / macOS
   # .venv\Scripts\activate         # Windows
   ```

2. **Install Python dependencies and build the Rust extension:**

   ```bash
   pip install -r requirements.txt
   maturin develop --release
   ```

3. **Run the application:**
   ```bash
   python -m locker_app.main
   ```

> **WSL2 Note:** If running under WSLg, launch with X11 and software rendering enabled:
>
> ```bash
> QT_QPA_PLATFORM=xcb QT_IM_MODULE=none LIBGL_ALWAYS_SOFTWARE=1 python -m locker_app.main
> ```

## Security Model

- **Zero Plaintext Storage:** All vault entries, notes, and TOTP secrets are encrypted in a single `.pslckr` file using a Data Encryption Key (DEK).
- **Separated Key Slots:** Unlocking via the OS Keychain uses a dedicated 32-byte random key slot encrypted in the vault header—moving the `.pslckr` file to another machine still requires the master password.
- **Minimal Exposure Window:** Secrets are only retrieved from Rust on demand when copying or editing an entry.

## License

MIT

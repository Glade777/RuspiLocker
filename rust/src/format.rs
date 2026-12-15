use crate::crypto::{
    decrypt_b64, decrypt_raw, derive_kek_from_password, encrypt_b64, encrypt_raw, fill_random,
    CryptoError, KdfParams, SecretKey, KEY_LEN, XNONCE_LEN,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zeroize::Zeroize;

const MAGIC: &[u8; 8] = b"PSLCKR\0\x01";
const FORMAT_VERSION: u8 = 1;
const MAX_HEADER_BYTES: usize = 1024 * 1024; // Защита от OOM при повреждённом файле (1 МБ)

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("Ошибка ввода-вывода: {0}")]
    Io(#[from] std::io::Error),
    #[error("Ошибка сериализации заголовка: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Криптографическая ошибка: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Файл не является корректным хранилищем PassLocker")]
    InvalidMagic,
    #[error("Неподдерживаемая версия формата файла: {0}")]
    UnsupportedVersion(u8),
    #[error("Файл повреждён или усечён")]
    CorruptedFile,
    #[error("Подходящий слот ключа не найден")]
    SlotNotFound,
}

/// Способы разблокировки одного и того же DEK.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KeySlot {
    Password {
        id: String,
        wrapped_dek: String,
        nonce: String,
    },
    Biometric {
        id: String,
        label: String,
        wrapped_dek: String,
        nonce: String,
    },
    PasskeyPrf {
        id: String,
        credential_id: String,
        prf_salt: String,
        wrapped_dek: String,
        nonce: String,
    },
}

impl KeySlot {
    pub fn id(&self) -> &str {
        match self {
            KeySlot::Password { id, .. }
            | KeySlot::Biometric { id, .. }
            | KeySlot::PasskeyPrf { id, .. } => id,
        }
    }

    fn slot_aad(&self) -> Vec<u8> {
        let kind = match self {
            KeySlot::Password { .. } => "password",
            KeySlot::Biometric { .. } => "biometric",
            KeySlot::PasskeyPrf { .. } => "passkey_prf",
        };
        format!("slot:{}:{}", kind, self.id()).into_bytes()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHeader {
    pub kdf: KdfParams,
    pub slots: Vec<KeySlot>,
}

/// Управляет метаданными контейнера и операциями чтения/записи на диск.
#[derive(Debug, Clone)]
pub struct VaultContainer {
    pub header: VaultHeader,
}

impl VaultContainer {
    /// Создаёт новый сейф в памяти, генерирует случайный DEK и оборачивает его мастер-паролем.
    pub fn create_new(master_password: &[u8]) -> Result<(Self, SecretKey), FormatError> {
        let dek = SecretKey::generate()?;
        let kdf = KdfParams::default_new()?;
        let kek = derive_kek_from_password(master_password, &kdf)?;

        let slot = wrap_dek_for_password(&dek, &kek, "primary-password".to_string())?;
        let header = VaultHeader {
            kdf,
            slots: vec![slot],
        };

        Ok((Self { header }, dek))
    }

    /// Открывает файл-сейф по мастер-паролю и возвращает (контейнер, DEK, расшифрованные байты базы).
    pub fn open_with_password(
        path: &Path,
        master_password: &[u8],
    ) -> Result<(Self, SecretKey, Vec<u8>), FormatError> {
        let (header, payload_nonce, ciphertext, aad) = read_raw_container(path)?;

        let password_slot = header
            .slots
            .iter()
            .find(|s| matches!(s, KeySlot::Password { .. }))
            .ok_or(FormatError::SlotNotFound)?;

        let kek = derive_kek_from_password(master_password, &header.kdf)?;
        let dek = unwrap_dek(password_slot, &kek)?;
        let plaintext = decrypt_raw(&dek, &payload_nonce, &ciphertext, &aad)?;

        Ok((Self { header }, dek, plaintext))
    }

    /// Открывает сейф через слот биометрии или Passkey PRF (где KEK уже получен от ОС или токена).
    pub fn open_with_raw_kek(
        path: &Path,
        slot_id: &str,
        raw_kek: &[u8; KEY_LEN],
    ) -> Result<(Self, SecretKey, Vec<u8>), FormatError> {
        let (header, payload_nonce, ciphertext, aad) = read_raw_container(path)?;

        let slot = header
            .slots
            .iter()
            .find(|s| s.id() == slot_id)
            .ok_or(FormatError::SlotNotFound)?;

        let kek = SecretKey::from_bytes(*raw_kek);
        let dek = unwrap_dek(slot, &kek)?;
        let plaintext = decrypt_raw(&dek, &payload_nonce, &ciphertext, &aad)?;

        Ok((Self { header }, dek, plaintext))
    }

    /// Добавляет слот биометрии и возвращает (slot_id, секрет для сохранения в OS Keychain).
    pub fn add_biometric_slot(
        &mut self,
        dek: &SecretKey,
        slot_id: String,
        label: String,
    ) -> Result<[u8; KEY_LEN], FormatError> {
        let keychain_kek = SecretKey::generate()?;
        let mut raw_secret = [0u8; KEY_LEN];
        raw_secret.copy_from_slice(keychain_kek.as_bytes());

        let slot_aad = format!("slot:biometric:{slot_id}").into_bytes();
        let (nonce, wrapped_dek) = encrypt_b64(&keychain_kek, dek.as_bytes(), &slot_aad)?;

        // Удаляем старый слот с таким же ID, если перезаписываем
        self.header.slots.retain(|s| s.id() != slot_id);
        self.header.slots.push(KeySlot::Biometric {
            id: slot_id,
            label,
            wrapped_dek,
            nonce,
        });

        Ok(raw_secret)
    }

    /// Меняет мастер-пароль: обновляет соль Argon2id и перешифровывает только слот DEK.
    pub fn change_master_password(
        &mut self,
        dek: &SecretKey,
        new_password: &[u8],
    ) -> Result<(), FormatError> {
        let new_kdf = KdfParams::default_new()?;
        let new_kek = derive_kek_from_password(new_password, &new_kdf)?;
        let new_slot = wrap_dek_for_password(dek, &new_kek, "primary-password".to_string())?;

        self.header.kdf = new_kdf;
        self.header
            .slots
            .retain(|s| !matches!(s, KeySlot::Password { .. }));
        self.header.slots.insert(0, new_slot);
        Ok(())
    }

    /// Шифрует тело базы и атомарно записывает контейнер на диск с созданием резервной копии.
    pub fn save_to_file(
        &self,
        target_path: &Path,
        dek: &SecretKey,
        plaintext_payload: &[u8],
        max_backups: usize,
    ) -> Result<(), FormatError> {
        let header_json = serde_json::to_vec(&self.header)?;
        if header_json.len() > MAX_HEADER_BYTES {
            return Err(FormatError::CorruptedFile);
        }

        // Формируем префикс файла, который также служит AAD
        let mut prefix = Vec::with_capacity(8 + 1 + 4 + header_json.len() + XNONCE_LEN);
        prefix.extend_from_slice(MAGIC);
        prefix.push(FORMAT_VERSION);
        prefix.extend_from_slice(&(header_json.len() as u32).to_le_bytes());
        prefix.extend_from_slice(&header_json);

        // Временный заполнитель под 24-байтный nonce, чтобы сгенерировать реальный nonce
        // и сразу включить его в AAD.
        let mut aad_with_nonce = prefix;
        let nonce_placeholder = [0u8; XNONCE_LEN];
        let nonce_offset = aad_with_nonce.len();
        aad_with_nonce.extend_from_slice(&nonce_placeholder);

        let mut random_nonce = [0u8; XNONCE_LEN];
        fill_random(&mut random_nonce)?;
        aad_with_nonce[nonce_offset..].copy_from_slice(&random_nonce);

        // Шифруем с уже заполненным nonce внутри AAD
        let (_, ciphertext) = encrypt_with_fixed_nonce(dek, &random_nonce, plaintext_payload, &aad_with_nonce)?;

        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }

        // Снапшот предыдущей версии перед перезаписью
        if target_path.exists() && max_backups > 0 {
            create_rolling_backup(target_path, max_backups)?;
        }

        // Атомарная запись: временный файл в той же директории -> fsync -> rename
        let tmp_path = make_temp_path(target_path)?;
        {
            let mut tmp_file = File::create(&tmp_path)?;
            tmp_file.write_all(&aad_with_nonce)?;
            tmp_file.write_all(&ciphertext)?;
            tmp_file.sync_all()?;
        }

        fs::rename(&tmp_path, target_path)?;
        Ok(())
    }
}

fn encrypt_with_fixed_nonce(
    key: &SecretKey,
    nonce: &[u8; XNONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<([u8; XNONCE_LEN], Vec<u8>), CryptoError> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        XChaCha20Poly1305, XNonce,
    };

    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| CryptoError::InvalidLength)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;
    Ok((*nonce, ciphertext))
}

fn wrap_dek_for_password(
    dek: &SecretKey,
    kek: &SecretKey,
    id: String,
) -> Result<KeySlot, FormatError> {
    let aad = format!("slot:password:{id}").into_bytes();
    let (nonce, wrapped_dek) = encrypt_b64(kek, dek.as_bytes(), &aad)?;
    Ok(KeySlot::Password {
        id,
        wrapped_dek,
        nonce,
    })
}

fn unwrap_dek(slot: &KeySlot, kek: &SecretKey) -> Result<SecretKey, FormatError> {
    let (wrapped_dek, nonce) = match slot {
        KeySlot::Password {
            wrapped_dek, nonce, ..
        }
        | KeySlot::Biometric {
            wrapped_dek, nonce, ..
        }
        | KeySlot::PasskeyPrf {
            wrapped_dek, nonce, ..
        } => (wrapped_dek, nonce),
    };

    let mut dek_vec = decrypt_b64(kek, nonce, wrapped_dek, &slot.slot_aad())?;
    if dek_vec.len() != KEY_LEN {
        dek_vec.zeroize();
        return Err(FormatError::Crypto(CryptoError::InvalidLength));
    }

    let mut dek_arr = [0u8; KEY_LEN];
    dek_arr.copy_from_slice(&dek_vec);
    dek_vec.zeroize();

    Ok(SecretKey::from_bytes(dek_arr))
}

fn read_raw_container(
    path: &Path,
) -> Result<(VaultHeader, [u8; XNONCE_LEN], Vec<u8>, Vec<u8>), FormatError> {
    let mut file = File::open(path)?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;

    // Минимум: 8 (MAGIC) + 1 (VER) + 4 (LEN) + 24 (NONCE) + 16 (POLY1305 TAG) = 53 байта
    if buf.len() < 53 {
        return Err(FormatError::CorruptedFile);
    }

    if &buf[0..8] != MAGIC {
        return Err(FormatError::InvalidMagic);
    }

    let version = buf[8];
    if version != FORMAT_VERSION {
        return Err(FormatError::UnsupportedVersion(version));
    }

    let header_len = u32::from_le_bytes(
        buf[9..13]
            .try_into()
            .map_err(|_| FormatError::CorruptedFile)?,
    ) as usize;

    if header_len == 0 || header_len > MAX_HEADER_BYTES {
        return Err(FormatError::CorruptedFile);
    }

    let header_end = 13 + header_len;
    let nonce_end = header_end + XNONCE_LEN;

    if buf.len() < nonce_end + 16 {
        return Err(FormatError::CorruptedFile);
    }

    let header: VaultHeader = serde_json::from_slice(&buf[13..header_end])?;
    let payload_nonce: [u8; XNONCE_LEN] = buf[header_end..nonce_end]
        .try_into()
        .map_err(|_| FormatError::CorruptedFile)?;

    let aad = buf[0..nonce_end].to_vec();
    let ciphertext = buf[nonce_end..].to_vec();

    Ok((header, payload_nonce, ciphertext, aad))
}

fn make_temp_path(target_path: &Path) -> Result<PathBuf, FormatError> {
    let mut suffix = [0u8; 6];
    fill_random(&mut suffix)?;
    let hex_suffix = B64
        .encode(suffix)
        .replace('/', "_")
        .replace('+', "-");
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.db");
    Ok(target_path.with_file_name(format!(".{file_name}.{hex_suffix}.tmp")))
}

fn create_rolling_backup(target_path: &Path, max_backups: usize) -> Result<(), FormatError> {
    let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
    let backup_dir = parent.join("backups");
    fs::create_dir_all(&backup_dir)?;

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let backup_file = backup_dir.join(format!("vault_{ts}.bak"));
    fs::copy(target_path, &backup_file)?;

    // Удаляем старые снапшоты сверх лимита max_backups
    let mut entries: Vec<PathBuf> = fs::read_dir(&backup_dir)?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|ext| ext.to_str()) == Some("bak"))
        .collect();

    entries.sort();
    while entries.len() > max_backups {
        if let Some(oldest) = entries.first() {
            let _ = fs::remove_file(oldest);
            entries.remove(0);
        }
    }

    Ok(())
}
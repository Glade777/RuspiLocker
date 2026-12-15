use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, TryRngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const XNONCE_LEN: usize = 24;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Ошибка системного генератора случайных чисел: {0}")]
    Rng(String),
    #[error("Некорректные параметры Argon2id: {0}")]
    KdfParams(String),
    #[error("Ошибка вычисления Argon2id: {0}")]
    KdfHash(String),
    #[error("Неподдерживаемый алгоритм KDF: {0}")]
    UnsupportedKdf(String),
    #[error("Ошибка декодирования Base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("Некорректная длина ключа или nonce")]
    InvalidLength,
    #[error("Ошибка шифрования или проверки целостности данных (неверный ключ или файл повреждён)")]
    AeadFailure,
}

/// 256-битный ключ в оперативной памяти. Автоматически затирается нулями при удалении.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(pub [u8; KEY_LEN]);

impl SecretKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut buf = [0u8; KEY_LEN];
        fill_random(&mut buf)?;
        Ok(Self(buf))
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// Параметры KDF, сохраняемые в открытом заголовке файла-сейфа.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub alg: String,
    pub salt: String,
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// Создаёт параметры Argon2id по умолчанию (64 МБ RAM, 3 прохода, 4 потока).
    pub fn default_new() -> Result<Self, CryptoError> {
        let mut salt = [0u8; SALT_LEN];
        fill_random(&mut salt)?;
        Ok(Self {
            alg: "argon2id".to_string(),
            salt: B64.encode(salt),
            mem_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        })
    }
}

pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    OsRng
        .try_fill_bytes(dest)
        .map_err(|e| CryptoError::Rng(e.to_string()))
}

/// Выводит 256-битный KEK из мастер-пароля с помощью Argon2id.
pub fn derive_kek_from_password(
    password: &[u8],
    params: &KdfParams,
) -> Result<SecretKey, CryptoError> {
    if params.alg != "argon2id" {
        return Err(CryptoError::UnsupportedKdf(params.alg.clone()));
    }

    let salt = B64.decode(&params.salt)?;
    if salt.len() < 8 {
        return Err(CryptoError::InvalidLength);
    }

    let argon_params = Params::new(
        params.mem_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| CryptoError::KdfParams(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut kek = SecretKey([0u8; KEY_LEN]);

    argon2
        .hash_password_into(password, &salt, &mut kek.0)
        .map_err(|e| CryptoError::KdfHash(e.to_string()))?;

    Ok(kek)
}

/// Шифрует произвольные байты (используется для тела сейфа без накладных расходов Base64).
pub fn encrypt_raw(
    key: &SecretKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<([u8; XNONCE_LEN], Vec<u8>), CryptoError> {
    let mut nonce_bytes = [0u8; XNONCE_LEN];
    fill_random(&mut nonce_bytes)?;

    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| CryptoError::InvalidLength)?;

    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;

    Ok((nonce_bytes, ciphertext))
}

/// Расшифровывает и проверяет тег аутентификации Poly1305 для бинарного блока.
pub fn decrypt_raw(
    key: &SecretKey,
    nonce_bytes: &[u8; XNONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| CryptoError::InvalidLength)?;

    cipher
        .decrypt(
            XNonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)
}

/// Удобная обёртка с Base64 для шифрования коротких ключей в JSON-слотах заголовка.
pub fn encrypt_b64(
    key: &SecretKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(String, String), CryptoError> {
    let (nonce, ciphertext) = encrypt_raw(key, plaintext, aad)?;
    Ok((B64.encode(nonce), B64.encode(ciphertext)))
}

/// Расшифровка Base64-полей из JSON-слотов заголовка.
pub fn decrypt_b64(
    key: &SecretKey,
    nonce_b64: &str,
    ciphertext_b64: &str,
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let nonce_vec = B64.decode(nonce_b64)?;
    let nonce: [u8; XNONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| CryptoError::InvalidLength)?;
    let ciphertext = B64.decode(ciphertext_b64)?;
    decrypt_raw(key, &nonce, &ciphertext, aad)
}

/// Криптостойкий генератор паролей без перекоса вероятностей (rejection sampling).
pub fn generate_password(
    length: usize,
    use_upper: bool,
    use_digits: bool,
    use_symbols: bool,
) -> Result<String, CryptoError> {
    let mut charset = Vec::from(&b"abcdefghijklmnopqrstuvwxyz"[..]);
    if use_upper {
        charset.extend_from_slice(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    }
    if use_digits {
        charset.extend_from_slice(b"0123456789");
    }
    if use_symbols {
        charset.extend_from_slice(b"!@#$%^&*()-_=+[]{};:,.<>?");
    }

    let char_len = charset.len();
    let max_valid = (256 / char_len) * char_len;
    let mut result = String::with_capacity(length);
    let mut rand_buf = [0u8; 64];

    while result.len() < length {
        fill_random(&mut rand_buf)?;
        for &byte in &rand_buf {
            if (byte as usize) < max_valid {
                result.push(charset[(byte as usize) % char_len] as char);
                if result.len() == length {
                    break;
                }
            }
        }
    }

    Ok(result)
}
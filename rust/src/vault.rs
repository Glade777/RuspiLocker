use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

const MAX_PASSWORD_HISTORY: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Login,
    SecureNote,
    Card,
}

impl EntryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::SecureNote => "secure_note",
            Self::Card => "card",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryItem {
    pub password: String,
    pub changed_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultEntry {
    pub id: String,
    pub kind: EntryKind,
    pub title: String,
    pub uris: Vec<String>,
    pub username: String,
    pub password: String,
    pub totp_secret: Option<String>,
    pub notes: String,
    pub history: Vec<PasswordHistoryItem>,
    pub created_at: u64,
    pub updated_at: u64,
    pub favorite: bool,
}

/// Безопасная проекция записи без секретов для передачи в Python UI.
#[derive(Debug, Clone)]
pub struct EntryMetadata {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub uris: Vec<String>,
    pub username: String,
    pub has_password: bool,
    pub has_totp: bool,
    pub favorite: bool,
    pub updated_at: u64,
}

impl VaultEntry {
    pub fn new_login(
        title: String,
        uris: Vec<String>,
        username: String,
        password: String,
        totp_secret: Option<String>,
        notes: String,
    ) -> Self {
        let now = unix_now();
        Self {
            id: Uuid::now_v7().to_string(),
            kind: EntryKind::Login,
            title,
            uris,
            username,
            password,
            totp_secret,
            notes,
            history: Vec::new(),
            created_at: now,
            updated_at: now,
            favorite: false,
        }
    }

    /// Обновляет пароль с сохранением предыдущего значения в историю.
    pub fn update_password(&mut self, new_password: String) {
        if !self.password.is_empty() && self.password != new_password {
            let old = std::mem::take(&mut self.password);
            self.history.insert(
                0,
                PasswordHistoryItem {
                    password: old,
                    changed_at: unix_now(),
                },
            );
            if self.history.len() > MAX_PASSWORD_HISTORY {
                self.history.truncate(MAX_PASSWORD_HISTORY);
            }
        }
        self.password = new_password;
        self.updated_at = unix_now();
    }

    pub fn to_metadata(&self) -> EntryMetadata {
        EntryMetadata {
            id: self.id.clone(),
            kind: self.kind.as_str().to_string(),
            title: self.title.clone(),
            uris: self.uris.clone(),
            username: self.username.clone(),
            has_password: !self.password.is_empty(),
            has_totp: self
                .totp_secret
                .as_ref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false),
            favorite: self.favorite,
            updated_at: self.updated_at,
        }
    }

    /// Проверка совпадения домена для автозаполнения (защита от фишинга).
    pub fn matches_uri(&self, query_uri: &str) -> bool {
        let target_host = normalize_host(query_uri);
        if target_host.is_empty() {
            return false;
        }

        self.uris.iter().any(|stored| {
            let host = normalize_host(stored);
            !host.is_empty() && (target_host == host || target_host.ends_with(&format!(".{host}")))
        })
    }
}

pub fn normalize_host(input: &str) -> String {
    let trimmed = input.trim().to_ascii_lowercase();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    let host_port = without_scheme.split('/').next().unwrap_or(without_scheme);
    let host = host_port.split(':').next().unwrap_or(host_port);
    host.trim_end_matches('.').to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultData {
    pub schema_version: u32,
    pub entries: Vec<VaultEntry>,
}

impl Default for VaultData {
    fn default() -> Self {
        Self {
            schema_version: 1,
            entries: Vec::new(),
        }
    }
}

impl VaultData {
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
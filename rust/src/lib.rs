pub mod crypto;
pub mod format;
pub mod totp;
pub mod vault;

use crate::crypto::{generate_password, SecretKey, KEY_LEN};
use crate::format::{FormatError, VaultContainer};
use crate::totp::{generate_totp, TotpError};
use crate::vault::{unix_now, EntryMetadata, VaultData, VaultEntry};
use pyo3::exceptions::{PyKeyError, PyPermissionError, PyValueError};
use pyo3::prelude::*;
use std::path::PathBuf;
use std::sync::Mutex;
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
enum SessionError {
    #[error("Хранилище заблокировано")]
    Locked,
    #[error("Запись с ID '{0}' не найдена")]
    NotFound(String),
    #[error("У записи не настроен 2FA (TOTP)")]
    NoTotp,
    #[error("{0}")]
    Format(#[from] FormatError),
    #[error("{0}")]
    Totp(#[from] TotpError),
    #[error("Ошибка сериализации данных сейфа: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Внутренняя блокировка потока повреждена")]
    PoisonedLock,
}

impl From<SessionError> for PyErr {
    fn from(err: SessionError) -> Self {
        match err {
            SessionError::Locked => PyPermissionError::new_err(err.to_string()),
            SessionError::NotFound(_) => PyKeyError::new_err(err.to_string()),
            _ => PyValueError::new_err(err.to_string()),
        }
    }
}

struct UnlockedState {
    vault_path: PathBuf,
    container: VaultContainer,
    dek: SecretKey,
    data: VaultData,
    max_backups: usize,
}

impl UnlockedState {
    fn persist(&self) -> Result<(), SessionError> {
        let mut payload = self.data.to_bytes()?;
        let res = self.container.save_to_file(
            &self.vault_path,
            &self.dek,
            &payload,
            self.max_backups,
        );
        payload.zeroize();
        res?;
        Ok(())
    }
}

/// Публичные метаданные записи для отображения в списке Python GUI (без секретов).
#[pyclass(get_all)]
#[derive(Clone)]
pub struct EntrySummary {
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

impl From<EntryMetadata> for EntrySummary {
    fn from(m: EntryMetadata) -> Self {
        Self {
            id: m.id,
            kind: m.kind,
            title: m.title,
            uris: m.uris,
            username: m.username,
            has_password: m.has_password,
            has_totp: m.has_totp,
            favorite: m.favorite,
            updated_at: m.updated_at,
        }
    }
}

#[pyclass(get_all)]
#[derive(Clone)]
pub struct TotpCode {
    pub code: String,
    pub remaining_seconds: u32,
}

#[pyclass]
pub struct VaultSession {
    state: Mutex<Option<UnlockedState>>,
    max_backups: usize,
}

#[pymethods]
impl VaultSession {
    #[new]
    #[pyo3(signature = (max_backups = 5))]
    fn new(max_backups: usize) -> Self {
        Self {
            state: Mutex::new(None),
            max_backups,
        }
    }

    fn is_unlocked(&self) -> PyResult<bool> {
        let guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        Ok(guard.is_some())
    }

    fn create_vault(
        &self,
        py: Python<'_>,
        vault_path: String,
        master_password: String,
    ) -> PyResult<()> {
        let mut pw_bytes = master_password.into_bytes();
        let path = PathBuf::from(vault_path);
        let max_backups = self.max_backups;

        let created = py.allow_threads(|| -> Result<UnlockedState, SessionError> {
            let (container, dek) = VaultContainer::create_new(&pw_bytes)?;
            pw_bytes.zeroize();

            let data = VaultData::default();
            let state = UnlockedState {
                vault_path: path,
                container,
                dek,
                data,
                max_backups,
            };
            state.persist()?;
            Ok(state)
        })?;

        let mut guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        *guard = Some(created);
        Ok(())
    }

    fn unlock(&self, py: Python<'_>, vault_path: String, master_password: String) -> PyResult<()> {
        let mut pw_bytes = master_password.into_bytes();
        let path = PathBuf::from(vault_path);
        let max_backups = self.max_backups;

        let unlocked = py.allow_threads(|| -> Result<UnlockedState, SessionError> {
            let (container, dek, mut plaintext) =
                VaultContainer::open_with_password(&path, &pw_bytes)?;
            pw_bytes.zeroize();

            let data_res = VaultData::from_bytes(&plaintext);
            plaintext.zeroize();
            let data = data_res?;

            Ok(UnlockedState {
                vault_path: path,
                container,
                dek,
                data,
                max_backups,
            })
        })?;

        let mut guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        *guard = Some(unlocked);
        Ok(())
    }

    fn unlock_with_slot(
        &self,
        py: Python<'_>,
        vault_path: String,
        slot_id: String,
        mut raw_kek: Vec<u8>,
    ) -> PyResult<()> {
        if raw_kek.len() != KEY_LEN {
            raw_kek.zeroize();
            return Err(PyValueError::new_err("Длина ключа слота должна составлять 32 байта"));
        }

        let mut kek_arr = [0u8; KEY_LEN];
        kek_arr.copy_from_slice(&raw_kek);
        raw_kek.zeroize();

        let path = PathBuf::from(vault_path);
        let max_backups = self.max_backups;

        let unlocked = py.allow_threads(|| -> Result<UnlockedState, SessionError> {
            let open_res = VaultContainer::open_with_raw_kek(&path, &slot_id, &kek_arr);
            kek_arr.zeroize();
            let (container, dek, mut plaintext) = open_res?;

            let data_res = VaultData::from_bytes(&plaintext);
            plaintext.zeroize();
            let data = data_res?;

            Ok(UnlockedState {
                vault_path: path,
                container,
                dek,
                data,
                max_backups,
            })
        })?;

        let mut guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        *guard = Some(unlocked);
        Ok(())
    }

    fn lock(&self) -> PyResult<()> {
        let mut guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        *guard = None;
        Ok(())
    }

    fn list_entries(&self) -> PyResult<Vec<EntrySummary>> {
        let guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        let st = guard.as_ref().ok_or(SessionError::Locked)?;
        Ok(st
            .data
            .entries
            .iter()
            .map(|e| EntrySummary::from(e.to_metadata()))
            .collect())
    }

    fn find_entries_for_uri(&self, uri: String) -> PyResult<Vec<EntrySummary>> {
        let guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        let st = guard.as_ref().ok_or(SessionError::Locked)?;
        Ok(st
            .data
            .entries
            .iter()
            .filter(|e| e.matches_uri(&uri))
            .map(|e| EntrySummary::from(e.to_metadata()))
            .collect())
    }

    #[pyo3(signature = (title, uris, username, password, totp_secret = None, notes = String::new()))]
    fn add_login(
        &self,
        title: String,
        uris: Vec<String>,
        username: String,
        password: String,
        totp_secret: Option<String>,
        notes: String,
    ) -> PyResult<String> {
        let mut guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        let st = guard.as_mut().ok_or(SessionError::Locked)?;

        let entry = VaultEntry::new_login(title, uris, username, password, totp_secret, notes);
        let id = entry.id.clone();
        st.data.entries.push(entry);
        st.persist()?;
        Ok(id)
    }

    #[pyo3(signature = (entry_id, title = None, uris = None, username = None, password = None, totp_secret = None, notes = None, favorite = None))]
    fn update_entry(
        &self,
        entry_id: String,
        title: Option<String>,
        uris: Option<Vec<String>>,
        username: Option<String>,
        password: Option<String>,
        totp_secret: Option<String>,
        notes: Option<String>,
        favorite: Option<bool>,
    ) -> PyResult<()> {
        let mut guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        let st = guard.as_mut().ok_or(SessionError::Locked)?;

        let entry = st
            .data
            .entries
            .iter_mut()
            .find(|e| e.id == entry_id)
            .ok_or_else(|| SessionError::NotFound(entry_id))?;

        if let Some(t) = title {
            entry.title = t;
        }
        if let Some(u) = uris {
            entry.uris = u;
        }
        if let Some(user) = username {
            entry.username = user;
        }
        if let Some(pw) = password {
            entry.update_password(pw);
        }
        if let Some(totp) = totp_secret {
            let trimmed = totp.trim().to_string();
            entry.totp_secret = if trimmed.is_empty() { None } else { Some(trimmed) };
        }
        if let Some(n) = notes {
            entry.notes = n;
        }
        if let Some(fav) = favorite {
            entry.favorite = fav;
        }
        entry.updated_at = unix_now();

        st.persist()?;
        Ok(())
    }

    fn delete_entry(&self, entry_id: String) -> PyResult<()> {
        let mut guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        let st = guard.as_mut().ok_or(SessionError::Locked)?;

        let prev_len = st.data.entries.len();
        st.data.entries.retain(|e| e.id != entry_id);
        if st.data.entries.len() == prev_len {
            return Err(SessionError::NotFound(entry_id).into());
        }

        st.persist()?;
        Ok(())
    }

    fn get_password(&self, entry_id: String) -> PyResult<String> {
        let guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        let st = guard.as_ref().ok_or(SessionError::Locked)?;

        let entry = st
            .data
            .entries
            .iter()
            .find(|e| e.id == entry_id)
            .ok_or_else(|| SessionError::NotFound(entry_id))?;

        Ok(entry.password.clone())
    }

    fn get_totp_code(&self, entry_id: String) -> PyResult<TotpCode> {
        let guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        let st = guard.as_ref().ok_or(SessionError::Locked)?;

        let entry = st
            .data
            .entries
            .iter()
            .find(|e| e.id == entry_id)
            .ok_or_else(|| SessionError::NotFound(entry_id))?;

        let secret = entry
            .totp_secret
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(SessionError::NoTotp)?;

        let (code, remaining_seconds) =
            generate_totp(secret, unix_now()).map_err(SessionError::from)?;
        Ok(TotpCode {
            code,
            remaining_seconds,
        })
    }

    fn get_notes(&self, entry_id: String) -> PyResult<String> {
        let guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        let st = guard.as_ref().ok_or(SessionError::Locked)?;

        let entry = st
            .data
            .entries
            .iter()
            .find(|e| e.id == entry_id)
            .ok_or_else(|| SessionError::NotFound(entry_id))?;

        Ok(entry.notes.clone())
    }

    fn enable_biometric_unlock(&self, slot_id: String, label: String) -> PyResult<Vec<u8>> {
        let mut guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        let st = guard.as_mut().ok_or(SessionError::Locked)?;

        let mut raw_secret = st
            .container
            .add_biometric_slot(&st.dek, slot_id, label)
            .map_err(SessionError::from)?;
        st.persist()?;

        let out = raw_secret.to_vec();
        raw_secret.zeroize();
        Ok(out)
    }

    fn change_master_password(&self, py: Python<'_>, new_master_password: String) -> PyResult<()> {
        let mut pw_bytes = new_master_password.into_bytes();
        let mut guard = self.state.lock().map_err(|_| SessionError::PoisonedLock)?;
        let st = guard.as_mut().ok_or(SessionError::Locked)?;

        py.allow_threads(|| -> Result<(), SessionError> {
            let res = st.container.change_master_password(&st.dek, &pw_bytes);
            pw_bytes.zeroize();
            res?;
            st.persist()?;
            Ok(())
        })?;

        Ok(())
    }

    #[staticmethod]
    #[pyo3(signature = (length = 20, use_upper = true, use_digits = true, use_symbols = true))]
    fn generate_password(
        length: usize,
        use_upper: bool,
        use_digits: bool,
        use_symbols: bool,
    ) -> PyResult<String> {
        generate_password(length, use_upper, use_digits, use_symbols)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<VaultSession>()?;
    m.add_class::<EntrySummary>()?;
    m.add_class::<TotpCode>()?;
    Ok(())
}
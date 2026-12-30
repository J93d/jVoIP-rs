//! contacts.rs
//! Encrypted local contact store for Google Contacts CSV imports.
//!
//! Security model:
//! - Only display name, phone number, and optional phone label are retained on import.
//!   All other Google CSV columns (emails, notes, addresses, birthdays, etc.) are
//!   discarded in memory before encryption.
//! - Stored at `%LOCALAPPDATA%\jVoIP-rs\contacts.enc` (never next to the exe or in
//!   OneDrive-synced folders like Documents/Desktop).
//! - Payload is encrypted with AES-256-GCM using a fresh random 256-bit DEK and fresh
//!   96-bit nonce per write, authenticated with version/mode AAD.
//! - Two DEK protection modes:
//!     * `Dpapi` (default): wrapped with Windows DPAPI (CurrentUser, UI_FORBIDDEN).
//!     * `Passphrase`: wrapped with a key derived via Argon2id + random 16-byte salt.
//! - Never log contact names, phone numbers, CSV rows, passphrases, or keys.

use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::TryRngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const GOOGLE_CONTACTS_URL: &str = "https://contacts.google.com";

const FILE_MAGIC: &str = "jvoip-rs-contacts";
const FORMAT_VERSION: u32 = 1;
const DPAPI_ENTROPY: &[u8] = b"jvoip-rs-contacts-v1";
const MAX_CSV_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CONTACTS: usize = 20_000;
const DEK_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const SALT_LEN: usize = 16;

// OWASP-aligned interactive desktop baseline (~19 MiB, 2 iterations, 1 lane).
const ARGON2_M_COST_KIB: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;
const MIN_PASSPHRASE_LEN: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtectionMode {
    Dpapi,
    Passphrase,
}

impl ProtectionMode {
    fn as_str(self) -> &'static str {
        match self {
            ProtectionMode::Dpapi => "dpapi",
            ProtectionMode::Passphrase => "passphrase",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct Contact {
    pub name: String,
    pub phone: String,
    #[serde(default)]
    pub label: String,
}

impl Contact {
    pub fn initials(&self) -> String {
        let mut out = String::new();
        for word in self.name.split_whitespace().take(2) {
            if let Some(ch) = word.chars().next() {
                for up in ch.to_uppercase() {
                    out.push(up);
                }
            }
        }
        if out.is_empty() {
            "#".to_string()
        } else {
            out
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedEnvelope {
    magic: String,
    version: u32,
    mode: ProtectionMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_salt_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_m_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_t_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_p_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wrap_nonce_hex: Option<String>,
    wrapped_dek_hex: String,
    data_nonce_hex: String,
    ciphertext_hex: String,
}

/// Summary of what's currently on disk without decrypting anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreStatus {
    None,
    Dpapi,
    Passphrase,
}

/// Default storage path: `%LOCALAPPDATA%\jVoIP-rs\contacts.enc`.
pub fn default_store_path() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .ok_or_else(|| anyhow!("LOCALAPPDATA environment variable is not set"))?;
        Ok(PathBuf::from(base).join("jVoIP-rs").join("contacts.enc"))
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
            .ok_or_else(|| anyhow!("Cannot determine local data directory"))?;
        Ok(base.join("jvoip-rs").join("contacts.enc"))
    }
}

/// User's Downloads directory (used as the default starting folder for CSV Browse).
pub fn default_downloads_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let home = std::env::var_os("USERPROFILE")?;
        let dir = PathBuf::from(home).join("Downloads");
        dir.is_dir().then_some(dir)
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var_os("HOME")?;
        let dir = PathBuf::from(home).join("Downloads");
        dir.is_dir().then_some(dir)
    }
}

/// Human-friendly display string for the storage location (no PII).
pub fn display_store_path() -> String {
    #[cfg(windows)]
    {
        r"%LOCALAPPDATA%\jVoIP-rs\contacts.enc".to_string()
    }
    #[cfg(not(windows))]
    {
        "~/.local/share/jvoip-rs/contacts.enc".to_string()
    }
}

/// Inspect the envelope header (if present) without decrypting contacts.
pub fn inspect_store(path: &Path) -> StoreStatus {
    let Ok(bytes) = std::fs::read(path) else {
        return StoreStatus::None;
    };
    let Ok(env) = serde_json::from_slice::<EncryptedEnvelope>(&bytes) else {
        return StoreStatus::None;
    };
    if env.magic != FILE_MAGIC || env.version != FORMAT_VERSION {
        return StoreStatus::None;
    }
    match env.mode {
        ProtectionMode::Dpapi => StoreStatus::Dpapi,
        ProtectionMode::Passphrase => StoreStatus::Passphrase,
    }
}

/// Delete the encrypted store file if it exists.
pub fn delete_store(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).context("Failed to remove contacts store"),
    }
}

/// Encrypt and atomically write contacts to `path`.
pub fn save_encrypted(
    path: &Path,
    contacts: &[Contact],
    mode: ProtectionMode,
    passphrase: Option<&str>,
) -> Result<()> {
    if contacts.len() > MAX_CONTACTS {
        bail!("Too many contacts (max {})", MAX_CONTACTS);
    }

    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    OsRng
        .try_fill_bytes(&mut *dek)
        .map_err(|e| anyhow!("OS RNG failed: {}", e))?;

    let mut data_nonce = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut data_nonce)
        .map_err(|e| anyhow!("OS RNG failed: {}", e))?;

    let plaintext = Zeroizing::new(serde_json::to_vec(contacts)?);
    let data_aad = data_aad(mode);
    let cipher = Aes256Gcm::new_from_slice(&*dek).map_err(|_| anyhow!("Invalid DEK length"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&data_nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: data_aad.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("Contacts encryption failed"))?;

    let envelope = match mode {
        ProtectionMode::Dpapi => {
            let wrapped = dpapi_protect(&*dek)?;
            EncryptedEnvelope {
                magic: FILE_MAGIC.to_string(),
                version: FORMAT_VERSION,
                mode,
                kdf_salt_hex: None,
                kdf_m_cost: None,
                kdf_t_cost: None,
                kdf_p_cost: None,
                wrap_nonce_hex: None,
                wrapped_dek_hex: hex::encode(&wrapped),
                data_nonce_hex: hex::encode(data_nonce),
                ciphertext_hex: hex::encode(&ciphertext),
            }
        }
        ProtectionMode::Passphrase => {
            let pw = passphrase
                .filter(|p| p.chars().count() >= MIN_PASSPHRASE_LEN)
                .ok_or_else(|| {
                    anyhow!(
                        "Passphrase must be at least {} characters",
                        MIN_PASSPHRASE_LEN
                    )
                })?;

            let mut salt = [0u8; SALT_LEN];
            OsRng
                .try_fill_bytes(&mut salt)
                .map_err(|e| anyhow!("OS RNG failed: {}", e))?;
            let salt_hex = hex::encode(salt);

            let kek = derive_kek(pw, &salt, ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST)?;

            let mut wrap_nonce = [0u8; NONCE_LEN];
            OsRng
                .try_fill_bytes(&mut wrap_nonce)
                .map_err(|e| anyhow!("OS RNG failed: {}", e))?;

            let wrap_aad = wrap_aad(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, &salt_hex);
            let wrap_cipher =
                Aes256Gcm::new_from_slice(&*kek).map_err(|_| anyhow!("Invalid KEK length"))?;
            let wrapped_dek = wrap_cipher
                .encrypt(
                    Nonce::from_slice(&wrap_nonce),
                    Payload {
                        msg: dek.as_slice(),
                        aad: wrap_aad.as_bytes(),
                    },
                )
                .map_err(|_| anyhow!("Failed to wrap encryption key"))?;

            EncryptedEnvelope {
                magic: FILE_MAGIC.to_string(),
                version: FORMAT_VERSION,
                mode,
                kdf_salt_hex: Some(salt_hex),
                kdf_m_cost: Some(ARGON2_M_COST_KIB),
                kdf_t_cost: Some(ARGON2_T_COST),
                kdf_p_cost: Some(ARGON2_P_COST),
                wrap_nonce_hex: Some(hex::encode(wrap_nonce)),
                wrapped_dek_hex: hex::encode(&wrapped_dek),
                data_nonce_hex: hex::encode(data_nonce),
                ciphertext_hex: hex::encode(&ciphertext),
            }
        }
    };

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).context("Failed to create contacts directory")?;
    }

    let serialized = serde_json::to_vec(&envelope)?;
    let tmp_path = path.with_extension("enc.tmp");
    {
        let mut f = File::create(&tmp_path).context("Failed to create temp contacts file")?;
        f.write_all(&serialized)
            .context("Failed to write encrypted contacts")?;
        f.sync_all().context("Failed to flush encrypted contacts")?;
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e).context("Failed to finalize encrypted contacts file");
    }
    Ok(())
}

/// Read and decrypt contacts from `path`.
/// Returns `(contacts, mode)`. For `Passphrase` mode, `passphrase` must be supplied.
pub fn load_encrypted(
    path: &Path,
    passphrase: Option<&str>,
) -> Result<(Vec<Contact>, ProtectionMode)> {
    let raw = std::fs::read(path).context("Failed to read contacts file")?;
    let env: EncryptedEnvelope =
        serde_json::from_slice(&raw).context("Contacts file is corrupted or unrecognized")?;

    if env.magic != FILE_MAGIC || env.version != FORMAT_VERSION {
        bail!("Unsupported contacts file format or version");
    }

    let dek = match env.mode {
        ProtectionMode::Dpapi => {
            let wrapped =
                hex::decode(&env.wrapped_dek_hex).map_err(|_| anyhow!("Corrupted wrapped key"))?;
            let unwrapped = dpapi_unprotect(&wrapped)?;
            if unwrapped.len() != DEK_LEN {
                bail!("Unexpected decrypted key length");
            }
            let mut key = Zeroizing::new([0u8; DEK_LEN]);
            key.copy_from_slice(&unwrapped);
            key
        }
        ProtectionMode::Passphrase => {
            let pw = passphrase
                .filter(|p| !p.is_empty())
                .ok_or_else(|| anyhow!("Passphrase is required to unlock contacts"))?;
            let salt_hex = env
                .kdf_salt_hex
                .as_deref()
                .ok_or_else(|| anyhow!("Missing KDF salt"))?;
            let salt = hex::decode(salt_hex).map_err(|_| anyhow!("Invalid KDF salt"))?;
            if salt.len() != SALT_LEN {
                bail!("Unexpected KDF salt length");
            }
            let m_cost = env
                .kdf_m_cost
                .ok_or_else(|| anyhow!("Missing KDF m_cost"))?;
            let t_cost = env
                .kdf_t_cost
                .ok_or_else(|| anyhow!("Missing KDF t_cost"))?;
            let p_cost = env
                .kdf_p_cost
                .ok_or_else(|| anyhow!("Missing KDF p_cost"))?;

            // Reject extreme DoS parameters from a tampered envelope.
            if !(8_192..=262_144).contains(&m_cost)
                || !(1..=10).contains(&t_cost)
                || !(1..=8).contains(&p_cost)
            {
                bail!("Invalid KDF parameters in contacts file");
            }

            let wrap_nonce_hex = env
                .wrap_nonce_hex
                .as_deref()
                .ok_or_else(|| anyhow!("Missing wrap nonce"))?;
            let wrap_nonce_vec =
                hex::decode(wrap_nonce_hex).map_err(|_| anyhow!("Invalid wrap nonce"))?;
            if wrap_nonce_vec.len() != NONCE_LEN {
                bail!("Unexpected wrap nonce length");
            }
            let wrapped_dek =
                hex::decode(&env.wrapped_dek_hex).map_err(|_| anyhow!("Invalid wrapped key"))?;

            let kek = derive_kek(pw, &salt, m_cost, t_cost, p_cost)?;
            let wrap_aad = wrap_aad(m_cost, t_cost, p_cost, salt_hex);
            let wrap_cipher =
                Aes256Gcm::new_from_slice(&*kek).map_err(|_| anyhow!("Invalid KEK length"))?;
            let unwrapped = Zeroizing::new(
                wrap_cipher
                    .decrypt(
                        Nonce::from_slice(&wrap_nonce_vec),
                        Payload {
                            msg: wrapped_dek.as_slice(),
                            aad: wrap_aad.as_bytes(),
                        },
                    )
                    .map_err(|_| anyhow!("Incorrect passphrase or tampered contacts file"))?,
            );
            if unwrapped.len() != DEK_LEN {
                bail!("Unexpected unwrapped key length");
            }
            let mut key = Zeroizing::new([0u8; DEK_LEN]);
            key.copy_from_slice(&unwrapped);
            key
        }
    };

    let data_nonce_vec =
        hex::decode(&env.data_nonce_hex).map_err(|_| anyhow!("Invalid data nonce"))?;
    if data_nonce_vec.len() != NONCE_LEN {
        bail!("Unexpected data nonce length");
    }
    let ciphertext = hex::decode(&env.ciphertext_hex).map_err(|_| anyhow!("Invalid ciphertext"))?;

    let data_aad = data_aad(env.mode);
    let cipher = Aes256Gcm::new_from_slice(&*dek).map_err(|_| anyhow!("Invalid DEK length"))?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&data_nonce_vec),
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: data_aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("Failed to decrypt contacts (file may be tampered)"))?,
    );

    let contacts: Vec<Contact> =
        serde_json::from_slice(&plaintext).context("Corrupted decrypted contacts payload")?;
    Ok((contacts, env.mode))
}

fn data_aad(mode: ProtectionMode) -> String {
    format!("{FILE_MAGIC}|v{FORMAT_VERSION}|{}|data", mode.as_str())
}

fn wrap_aad(m_cost: u32, t_cost: u32, p_cost: u32, salt_hex: &str) -> String {
    format!("{FILE_MAGIC}|v{FORMAT_VERSION}|passphrase|wrap|{m_cost}|{t_cost}|{p_cost}|{salt_hex}")
}

fn derive_kek(
    passphrase: &str,
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; DEK_LEN]>> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(DEK_LEN))
        .map_err(|e| anyhow!("Invalid Argon2 parameters: {}", e))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; DEK_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *kek)
        .map_err(|e| anyhow!("Key derivation failed: {}", e))?;
    Ok(kek)
}

/// Import a Google Contacts CSV (or simple Name/Phone CSV) from disk.
/// Automatically strips all columns except display name, phone number, and phone label.
pub fn import_csv_file(path: &Path) -> Result<Vec<Contact>> {
    let meta = std::fs::metadata(path).context("Cannot access CSV file")?;
    if meta.len() > MAX_CSV_BYTES {
        bail!(
            "CSV file is too large (max {} MB)",
            MAX_CSV_BYTES / (1024 * 1024)
        );
    }
    let bytes = Zeroizing::new(std::fs::read(path).context("Failed to read CSV file")?);
    import_csv_bytes(&bytes)
}

/// Parse CSV bytes in memory, retaining only name, phone, and optional label.
pub fn import_csv_bytes(bytes: &[u8]) -> Result<Vec<Contact>> {
    // Strip UTF-8 BOM if present (common in Google/Excel exports).
    let input = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);

    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(input);

    let headers: Vec<String> = rdr
        .headers()
        .context("CSV file has no readable header row")?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let find_col = |candidates: &[&str]| -> Option<usize> {
        headers
            .iter()
            .position(|h| candidates.iter().any(|c| h == c))
    };

    let idx_first = find_col(&["first name", "given name"]);
    let idx_middle = find_col(&["middle name", "additional name"]);
    let idx_last = find_col(&["last name", "family name"]);
    let idx_full = find_col(&["name", "full name", "display name"]);
    let idx_org = find_col(&["organization name", "organization 1 - name", "company"]);
    let idx_file_as = find_col(&["file as"]);

    // Collect every "phone N - value" / "phone N - type" pair (Google Contacts format).
    let mut phone_cols: Vec<(usize, Option<usize>)> = Vec::new();
    for (i, h) in headers.iter().enumerate() {
        if h.starts_with("phone ") && h.ends_with("- value") {
            let prefix = h.trim_end_matches("- value");
            let type_header = format!("{} - type", prefix.trim_end());
            let type_idx = headers.iter().position(|x| x == &type_header);
            phone_cols.push((i, type_idx));
        }
    }
    // Simple CSV fallback ("phone", "phone number", "mobile", "number", "tel").
    if phone_cols.is_empty() {
        for (i, h) in headers.iter().enumerate() {
            if matches!(
                h.as_str(),
                "phone" | "phone number" | "mobile" | "number" | "tel" | "telephone"
            ) {
                phone_cols.push((i, None));
            }
        }
    }

    if phone_cols.is_empty() {
        bail!("No phone number columns found. Export as 'Google CSV' from contacts.google.com.");
    }

    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut out: Vec<Contact> = Vec::new();

    for row_res in rdr.records() {
        let Ok(record) = row_res else {
            continue;
        };

        let get = |idx: Option<usize>| -> &str {
            idx.and_then(|i| record.get(i)).map(str::trim).unwrap_or("")
        };

        let name = build_display_name(
            get(idx_full),
            get(idx_first),
            get(idx_middle),
            get(idx_last),
            get(idx_org),
            get(idx_file_as),
        );

        for &(val_idx, type_idx) in &phone_cols {
            let raw_val = record.get(val_idx).map(str::trim).unwrap_or("");
            if raw_val.is_empty() {
                continue;
            }
            let raw_label = type_idx
                .and_then(|i| record.get(i))
                .map(str::trim)
                .unwrap_or("");
            // Clean Google's "* " prefix on labels like "* Mobile"
            let label = raw_label
                .trim_start_matches('*')
                .trim()
                .split(":::")
                .next()
                .unwrap_or("")
                .trim()
                .to_string();

            // Google CSV packs multiple phone numbers inside one field separated by ":::"
            for piece in raw_val.split(":::") {
                let phone = clean_phone_display(piece);
                let digits = digits_only(&phone);
                if digits.is_empty() {
                    continue;
                }
                let final_name = if name.is_empty() {
                    phone.clone()
                } else {
                    name.clone()
                };
                let dedup_key = (final_name.to_ascii_lowercase(), digits);
                if seen.insert(dedup_key) {
                    out.push(Contact {
                        name: final_name,
                        phone,
                        label: label.clone(),
                    });
                    if out.len() >= MAX_CONTACTS {
                        break;
                    }
                }
            }
            if out.len() >= MAX_CONTACTS {
                break;
            }
        }
        if out.len() >= MAX_CONTACTS {
            break;
        }
    }

    sort_contacts(&mut out);

    Ok(out)
}

/// Sort contacts case-insensitively by name, then by phone number.
pub fn sort_contacts(contacts: &mut [Contact]) {
    contacts.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.phone.cmp(&b.phone))
    });
}

fn contact_dedup_key(contact: &Contact) -> (String, String) {
    (
        contact.name.to_ascii_lowercase(),
        digits_only(&contact.phone),
    )
}

/// Validate and normalize a manually entered contact.
pub fn normalize_manual_contact(name: &str, phone: &str, label: &str) -> Result<Contact> {
    let clean_name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean_name.is_empty() {
        bail!("Name is required.");
    }
    if clean_name.chars().count() > 120 {
        bail!("Name is too long (max 120 characters).");
    }
    let clean_phone = clean_phone_display(phone);
    if digits_only(&clean_phone).is_empty() {
        bail!("Phone number must contain at least one digit.");
    }
    if clean_phone.chars().count() > 40 {
        bail!("Phone number is too long (max 40 characters).");
    }
    let clean_label = label.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean_label.chars().count() > 40 {
        bail!("Label is too long (max 40 characters).");
    }
    Ok(Contact {
        name: clean_name,
        phone: clean_phone,
        label: clean_label,
    })
}

/// Insert a single contact, rejecting exact `(name, phone-digits)` duplicates, and keep sorted.
pub fn add_contact(contacts: &mut Vec<Contact>, contact: Contact) -> Result<()> {
    if contacts.len() >= MAX_CONTACTS {
        bail!("Too many contacts (max {})", MAX_CONTACTS);
    }
    let key = contact_dedup_key(&contact);
    if contacts.iter().any(|c| contact_dedup_key(c) == key) {
        bail!("A contact with this name and phone number already exists.");
    }
    contacts.push(contact);
    sort_contacts(contacts);
    Ok(())
}

/// Remove the first contact matching exact `(name, phone, label)`.
pub fn remove_contact(contacts: &mut Vec<Contact>, name: &str, phone: &str, label: &str) -> bool {
    if let Some(idx) = contacts
        .iter()
        .position(|c| c.name == name && c.phone == phone && c.label == label)
    {
        contacts.remove(idx);
        true
    } else {
        false
    }
}

/// Merge newly imported contacts into an existing list, skipping `(name, phone-digits)` duplicates.
/// Returns `(merged_contacts, newly_added_count)`.
pub fn merge_contacts(existing: &[Contact], incoming: Vec<Contact>) -> (Vec<Contact>, usize) {
    let mut seen: HashSet<(String, String)> = existing.iter().map(contact_dedup_key).collect();
    let mut merged = existing.to_vec();
    let mut added = 0usize;

    for contact in incoming {
        if merged.len() >= MAX_CONTACTS {
            break;
        }
        let key = contact_dedup_key(&contact);
        if seen.insert(key) {
            merged.push(contact);
            added += 1;
        }
    }

    sort_contacts(&mut merged);
    (merged, added)
}

fn build_display_name(
    full: &str,
    first: &str,
    middle: &str,
    last: &str,
    org: &str,
    file_as: &str,
) -> String {
    if !full.is_empty() {
        return full.to_string();
    }
    let parts: Vec<&str> = [first, middle, last]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    if !parts.is_empty() {
        return parts.join(" ");
    }
    if !file_as.is_empty() {
        return file_as.to_string();
    }
    org.to_string()
}

fn clean_phone_display(raw: &str) -> String {
    let trimmed = raw.trim();
    // Keep only printable dialing characters and readable separators (turning any whitespace into single spaces).
    trimmed
        .chars()
        .filter(|c| {
            c.is_ascii_digit()
                || c.is_whitespace()
                || matches!(c, '+' | '*' | '#' | '-' | '(' | ')')
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Extract ASCII digits only (used for caller-ID matching and search).
pub fn digits_only(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

/// Match an incoming caller number against loaded contacts.
/// Matches exact digits or, for numbers with at least 10 digits, the last 10 digits
/// (handles `+91 98201 55432`, `919820155432`, `09820155432`, and `9820155432`).
pub fn find_caller<'a>(contacts: &'a [Contact], incoming: &str) -> Option<&'a Contact> {
    let inc_digits = digits_only(incoming);
    if inc_digits.is_empty() {
        return None;
    }
    let inc_tail = if inc_digits.len() >= 10 {
        Some(&inc_digits[inc_digits.len() - 10..])
    } else {
        None
    };

    contacts.iter().find(|c| {
        let cd = digits_only(&c.phone);
        if cd.is_empty() {
            return false;
        }
        if cd == inc_digits {
            return true;
        }
        if let Some(it) = inc_tail {
            if cd.len() >= 10 && &cd[cd.len() - 10..] == it {
                return true;
            }
        }
        false
    })
}

/// Source of the display name shown for an incoming call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerNameSource {
    /// Matched a saved contact (highest priority).
    Contact,
    /// Network-provided CNAP / SIP display name (used when no contact matches).
    Cnap,
    /// No display name available; display the caller number only.
    None,
}

/// Resolve an incoming caller's display name with saved contacts taking priority over CNAP.
pub fn resolve_caller_name(
    contacts: &[Contact],
    contacts_locked: bool,
    number: &str,
    cnap_name: Option<&str>,
) -> (String, CallerNameSource) {
    if !contacts_locked {
        if let Some(contact) = find_caller(contacts, number) {
            let saved = contact.name.trim();
            if !saved.is_empty() {
                return (saved.to_string(), CallerNameSource::Contact);
            }
        }
    }
    if let Some(cnap) = cnap_name.map(str::trim).filter(|s| !s.is_empty()) {
        return (cnap.to_string(), CallerNameSource::Cnap);
    }
    (String::new(), CallerNameSource::None)
}

/// Filter contacts by case-insensitive name substring or digit substring.
pub fn filter_contacts<'a>(contacts: &'a [Contact], query: &str, limit: usize) -> Vec<&'a Contact> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return contacts.iter().take(limit).collect();
    }
    let qd = digits_only(&q);
    contacts
        .iter()
        .filter(|c| {
            c.name.to_ascii_lowercase().contains(&q)
                || (!qd.is_empty() && digits_only(&c.phone).contains(&qd))
        })
        .take(limit)
        .collect()
}

/// Open `https://contacts.google.com` in the user's default browser without shell parsing.
pub fn open_google_contacts_url() {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", GOOGLE_CONTACTS_URL])
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("xdg-open")
            .arg(GOOGLE_CONTACTS_URL)
            .spawn();
    }
}

/// Copy plain text to the Windows clipboard using Win32 APIs (zero extra crates).
pub fn copy_to_clipboard(text: &str) -> Result<()> {
    #[cfg(windows)]
    unsafe {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::GlobalFree;
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
        };
        use windows_sys::Win32::System::Memory::{
            GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
        };

        const CF_UNICODETEXT: u32 = 13;

        let wide: Vec<u16> = OsStr::new(text)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let byte_len = wide.len() * std::mem::size_of::<u16>();

        if OpenClipboard(std::ptr::null_mut()) == 0 {
            bail!("Could not open Windows clipboard");
        }
        if EmptyClipboard() == 0 {
            CloseClipboard();
            bail!("Could not clear Windows clipboard");
        }
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem.is_null() {
            CloseClipboard();
            bail!("Clipboard memory allocation failed");
        }
        let dst = GlobalLock(hmem) as *mut u16;
        if dst.is_null() {
            GlobalFree(hmem);
            CloseClipboard();
            bail!("Clipboard memory lock failed");
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
        GlobalUnlock(hmem);

        if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
            GlobalFree(hmem);
            CloseClipboard();
            bail!("Failed to set clipboard text");
        }
        CloseClipboard();
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        bail!("Clipboard copy is only implemented on Windows");
    }
}

// ─── Windows DPAPI helpers ───────────────────────────────────────────────────

#[cfg(windows)]
fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len()).context("DPAPI input too large")?,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(DPAPI_ENTROPY.len()).context("DPAPI entropy too large")?,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &data_in,
            std::ptr::null(),
            &entropy,
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };
    if ok == 0 || data_out.pbData.is_null() {
        bail!("Windows DPAPI CryptProtectData failed");
    }
    let out = unsafe {
        let slice = std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(data_out.pbData as _);
        vec
    };
    Ok(out)
}

#[cfg(windows)]
fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len()).context("DPAPI input too large")?,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(DPAPI_ENTROPY.len()).context("DPAPI entropy too large")?,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &data_in,
            std::ptr::null_mut(),
            &entropy,
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };
    if ok == 0 || data_out.pbData.is_null() {
        bail!("Windows DPAPI CryptUnprotectData failed");
    }
    let out = unsafe {
        let slice = std::slice::from_raw_parts_mut(data_out.pbData, data_out.cbData as usize);
        let vec = Zeroizing::new(slice.to_vec());
        slice.zeroize();
        LocalFree(data_out.pbData as _);
        vec
    };
    Ok(out)
}

#[cfg(not(windows))]
fn dpapi_protect(_plaintext: &[u8]) -> Result<Vec<u8>> {
    bail!("DPAPI protection is only available on Windows; choose Passphrase mode instead")
}

#[cfg(not(windows))]
fn dpapi_unprotect(_ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    bail!("DPAPI decryption is only available on Windows")
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_contacts() -> Vec<Contact> {
        vec![
            Contact {
                name: "Aarav Sharma".to_string(),
                phone: "+91 98200 11223".to_string(),
                label: "Mobile".to_string(),
            },
            Contact {
                name: "Priya Nair".to_string(),
                phone: "+91 98201 55432".to_string(),
                label: "Home".to_string(),
            },
        ]
    }

    #[test]
    fn test_google_csv_import_strips_extra_columns_and_splits_multi() {
        let csv = "\u{FEFF}First Name,Middle Name,Last Name,E-mail 1 - Value,Notes,Phone 1 - Type,Phone 1 - Value,Phone 2 - Type,Phone 2 - Value\n\
                   Priya,,Nair,priya@example.com,secret note,* Mobile,+91 98201 55432 ::: 022 4000 8899,Work,022 2600 1080\n\
                   NoPhone,,Person,none@example.com,ignored,,,,\n\
                   Aarav,K.,Sharma,aarav@example.com,ignored,Home,+91 98200 11223,,\n";

        let list = import_csv_bytes(csv.as_bytes()).unwrap();
        assert_eq!(list.len(), 4);
        assert_eq!(list[0].name, "Aarav K. Sharma");
        assert_eq!(list[0].phone, "+91 98200 11223");
        assert_eq!(list[0].label, "Home");
        assert_eq!(list[1].name, "Priya Nair");
        assert_eq!(list[1].label, "Mobile");
        assert_eq!(list[2].phone, "022 2600 1080");
        assert_eq!(list[3].phone, "022 4000 8899");
        // Ensure stripped fields never appear anywhere
        for c in &list {
            assert!(!c.name.contains("example.com"));
            assert!(!c.phone.contains("secret"));
            assert!(!c.label.contains('*'));
        }
    }

    #[test]
    fn test_simple_csv_fallback() {
        let csv = "Name,Phone,Email\nMom,+91 98111 44556,mom@example.com\n";
        let list = import_csv_bytes(csv.as_bytes()).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "Mom");
        assert_eq!(list[0].phone, "+91 98111 44556");
    }

    #[test]
    fn test_find_caller_last_10_digits() {
        let list = sample_contacts();
        assert_eq!(
            find_caller(&list, "09820155432").unwrap().name,
            "Priya Nair"
        );
        assert_eq!(
            find_caller(&list, "919820155432").unwrap().name,
            "Priya Nair"
        );
        assert_eq!(find_caller(&list, "9820155432").unwrap().name, "Priya Nair");
        assert!(find_caller(&list, "9999999999").is_none());
    }

    #[test]
    fn test_resolve_caller_name_prioritizes_contacts_over_cnap() {
        let list = sample_contacts();

        // Saved contact overrides CNAP when unlocked.
        assert_eq!(
            resolve_caller_name(&list, false, "+919820155432", Some("NETWORK NAME")),
            ("Priya Nair".to_string(), CallerNameSource::Contact)
        );
        // Saved contact without CNAP.
        assert_eq!(
            resolve_caller_name(&list, false, "09820011223", None),
            ("Aarav Sharma".to_string(), CallerNameSource::Contact)
        );
        // Unknown caller falls back to CNAP.
        assert_eq!(
            resolve_caller_name(&list, false, "+919999999999", Some("RAJESH KUMAR")),
            ("RAJESH KUMAR".to_string(), CallerNameSource::Cnap)
        );
        // Locked contacts cannot match saved entries, so CNAP is shown as fallback.
        assert_eq!(
            resolve_caller_name(&list, true, "+919820155432", Some("PRIYA CNAP")),
            ("PRIYA CNAP".to_string(), CallerNameSource::Cnap)
        );
        // Locked contacts with no CNAP yield no name.
        assert_eq!(
            resolve_caller_name(&list, true, "+919820155432", None),
            (String::new(), CallerNameSource::None)
        );
        // Blank/missing CNAP for unknown caller yields no name.
        assert_eq!(
            resolve_caller_name(&list, false, "+919999999999", Some("   ")),
            (String::new(), CallerNameSource::None)
        );
    }

    #[test]
    fn test_passphrase_encrypt_roundtrip_and_tamper() {
        let dir = std::env::temp_dir().join(format!("jvoip_test_{}", uuid::Uuid::new_v4()));
        let path = dir.join("contacts.enc");
        let list = sample_contacts();

        save_encrypted(
            &path,
            &list,
            ProtectionMode::Passphrase,
            Some("CorrectHorse"),
        )
        .unwrap();
        assert_eq!(inspect_store(&path), StoreStatus::Passphrase);

        // Wrong passphrase fails
        assert!(load_encrypted(&path, Some("WrongPass")).is_err());
        // Missing passphrase fails
        assert!(load_encrypted(&path, None).is_err());

        // Right passphrase succeeds
        let (loaded, mode) = load_encrypted(&path, Some("CorrectHorse")).unwrap();
        assert_eq!(mode, ProtectionMode::Passphrase);
        assert_eq!(loaded, list);

        // Tamper ciphertext
        let mut env: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let ct = env["ciphertext_hex"].as_str().unwrap().to_string();
        let mut ct_bytes = hex::decode(ct).unwrap();
        ct_bytes[0] ^= 0xFF;
        env["ciphertext_hex"] = serde_json::Value::String(hex::encode(ct_bytes));
        std::fs::write(&path, serde_json::to_vec(&env).unwrap()).unwrap();
        assert!(load_encrypted(&path, Some("CorrectHorse")).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn test_dpapi_encrypt_roundtrip() {
        let dir = std::env::temp_dir().join(format!("jvoip_dpapi_{}", uuid::Uuid::new_v4()));
        let path = dir.join("contacts.enc");
        let list = sample_contacts();

        save_encrypted(&path, &list, ProtectionMode::Dpapi, None).unwrap();
        assert_eq!(inspect_store(&path), StoreStatus::Dpapi);

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("Priya"));
        assert!(!raw.contains("98201"));

        let (loaded, mode) = load_encrypted(&path, None).unwrap();
        assert_eq!(mode, ProtectionMode::Dpapi);
        assert_eq!(loaded, list);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_manual_add_remove_and_merge() {
        let mut list = sample_contacts();

        // Reject invalid inputs
        assert!(normalize_manual_contact("   ", "98200", "").is_err());
        assert!(normalize_manual_contact("Test", "abc", "").is_err());

        // Normalize and add
        let mom = normalize_manual_contact("  Mom  ", "+91  98111\t44556 ", " Family ").unwrap();
        assert_eq!(mom.name, "Mom");
        assert_eq!(mom.phone, "+91 98111 44556");
        assert_eq!(mom.label, "Family");

        add_contact(&mut list, mom.clone()).unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].name, "Aarav Sharma");
        assert_eq!(list[1].name, "Mom");
        assert_eq!(list[2].name, "Priya Nair");

        // Duplicate (case-insensitive name + same digits) rejected
        let dup = normalize_manual_contact("mom", "919811144556", "Mobile").unwrap();
        assert!(add_contact(&mut list, dup).is_err());
        assert_eq!(list.len(), 3);

        // Merge with overlapping + new contact
        let incoming = vec![
            Contact {
                name: "priya nair".to_string(),
                phone: "919820155432".to_string(),
                label: "Work".to_string(),
            },
            Contact {
                name: "Vikram".to_string(),
                phone: "022 2600 1080".to_string(),
                label: "Office".to_string(),
            },
        ];
        let (merged, added) = merge_contacts(&list, incoming);
        assert_eq!(added, 1);
        assert_eq!(merged.len(), 4);
        assert_eq!(merged[3].name, "Vikram");

        // Remove individual contact
        let mut list = merged;
        assert!(remove_contact(&mut list, "Mom", "+91 98111 44556", "Family"));
        assert_eq!(list.len(), 3);
        assert!(!remove_contact(&mut list, "Mom", "+91 98111 44556", "Family"));
    }
}

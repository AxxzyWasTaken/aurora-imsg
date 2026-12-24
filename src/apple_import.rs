//! Apple Messages SQLite (`chat.db` / `sms.db`) and iPhone Backup (`Manifest.db`)
//! importer for [`LocalStore`].
//!
//! Supports:
//! - macOS `~/Library/Messages/chat.db` (single file or Messages directory with
//!   sibling `Attachments/`).
//! - Unencrypted iPhone local backups (`MobileBackup2`, `Manifest.db` + hashed
//!   `HomeDomain` `Library/SMS/sms.db`, `MediaDomain` attachments, and
//!   `AddressBook.sqlitedb` + `AddressBookImages.sqlitedb`).
//! - Encrypted iPhone local backups (`Manifest.plist` `BackupKeyBag` TLV +
//!   double-PBKDF2 passcode key derivation + RFC 3394 AES-256-KW class/file key
//!   unwrap + AES-256-CBC decryption into a `0700` RAII temporary workspace).

use crate::error::{IMessageError, Result};
use crate::store::{LocalStore, StoredAttachment, StoredEdit, StoredMessage, StoredReaction};
use base64::Engine as _;
use cbc::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
use rand::RngCore;
use rusqlite::{Connection, OpenFlags};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;
use zeroize::Zeroizing;

type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Seconds between Unix epoch (`1970-01-01T00:00:00Z`) and Apple Cocoa epoch (`2001-01-01T00:00:00Z`).
const APPLE_EPOCH_OFFSET_SECS: u64 = 978_307_200;
const APPLE_EPOCH_OFFSET_NS: u64 = APPLE_EPOCH_OFFSET_SECS * 1_000_000_000;
/// Maximum balloon payload size persisted per message in `store.json` (256 KiB).
const MAX_STORED_BALLOON_BYTES: usize = 256 * 1024;
/// Standard iPhone backup SHA-1 fileID for `HomeDomain-Library/SMS/sms.db`.
const SMS_DB_FILE_ID: &str = "3d0d7e5fb2ce288813306e4d4636395e047a3d28";
/// Standard iPhone backup SHA-1 fileID for `HomeDomain-Library/AddressBook/AddressBook.sqlitedb`.
const ADDRESSBOOK_DB_FILE_ID: &str = "31bb7ba8914766d4ba40d6dfb6113c8b614be442";
/// Standard iPhone backup SHA-1 fileID for `HomeDomain-Library/AddressBook/AddressBookImages.sqlitedb`.
const ADDRESSBOOK_IMAGES_DB_FILE_ID: &str = "cd6702cea29fe89cf280a76794405adb17f9a0ee";
/// Keybag wrap bit indicating passcode wrapping (RFC 3394 AES-256-KW).
const KEYBAG_WRAP_PASSCODE: u32 = 0x02;

/// Detected Apple Messages source archive format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppleImportSourceKind {
    MacOsChatDb,
    IosBackupUnencrypted,
    IosBackupEncrypted,
}

impl std::fmt::Display for AppleImportSourceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MacOsChatDb => f.write_str("macOS chat.db"),
            Self::IosBackupUnencrypted => f.write_str("iPhone backup (unencrypted)"),
            Self::IosBackupEncrypted => f.write_str("iPhone backup (encrypted)"),
        }
    }
}

/// Options controlling [`import_apple_messages`].
#[derive(Clone, Debug)]
pub struct AppleImportOptions {
    /// Explicit attachments directory (overrides auto-detected sibling `Attachments/`).
    pub attachments_dir: Option<PathBuf>,
    /// Backup password for encrypted iPhone backups (`Manifest.plist` `IsEncrypted = true`).
    pub backup_password: Option<String>,
    /// Whether to copy/decrypt referenced attachments into `<state_dir>/attachments/`.
    pub copy_attachments: bool,
    /// Optional own handle (`tel:+...` or `mailto:...`) used for outgoing `sender` attribution.
    pub self_handle: Option<String>,
}

impl Default for AppleImportOptions {
    fn default() -> Self {
        Self {
            attachments_dir: None,
            backup_password: None,
            copy_attachments: true,
            self_handle: None,
        }
    }
}

/// Contact entry imported from an iPhone backup's AddressBook database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedContact {
    pub display_name: String,
    pub handles: Vec<String>,
    pub avatar_path: Option<PathBuf>,
}

/// Summary statistics returned by [`import_apple_messages`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleImportSummary {
    pub source_kind: AppleImportSourceKind,
    pub chats_imported: usize,
    pub messages_imported: usize,
    pub messages_updated: usize,
    pub tapbacks_imported: usize,
    pub edits_imported: usize,
    pub unsends_imported: usize,
    pub attachments_copied: usize,
    pub contacts_imported: Vec<ImportedContact>,
}

// ---------------------------------------------------------------------------
// RAII private temporary workspace (inside state_dir, never /tmp)
// ---------------------------------------------------------------------------

struct TempImportDir {
    path: PathBuf,
}

impl TempImportDir {
    fn create_in(state_dir: &Path) -> Result<Self> {
        ensure_dir_0700(state_dir)?;
        let mut suffix = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let path = state_dir.join(format!(
            ".apple-import-{}-{}",
            std::process::id(),
            hex::encode(suffix)
        ));
        ensure_dir_0700(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempImportDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// iOS BackupKeyBag TLV parser & decryption engine
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct BackupClassKeyEntry {
    clas: Option<u32>,
    wrap: u32,
    ktyp: Option<u32>,
    wpky: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default)]
struct BackupKeyBag {
    version: u32,
    bag_type: u32,
    salt: Vec<u8>,
    iter: u32,
    dpsl: Vec<u8>,
    dpic: u32,
    class_keys: Vec<BackupClassKeyEntry>,
}

fn read_u32_be(bytes: &[u8]) -> Result<u32> {
    if bytes.len() != 4 {
        return Err(IMessageError::Crypto(format!(
            "keybag integer tag expected 4 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn parse_backup_keybag(blob: &[u8]) -> Result<BackupKeyBag> {
    let mut bag = BackupKeyBag::default();
    let mut current: Option<BackupClassKeyEntry> = None;
    let mut pos = 0usize;

    while pos < blob.len() {
        if pos + 8 > blob.len() {
            return Err(IMessageError::Crypto(
                "truncated BackupKeyBag TLV header".into(),
            ));
        }
        let tag = &blob[pos..pos + 4];
        let len = u32::from_be_bytes([
            blob[pos + 4],
            blob[pos + 5],
            blob[pos + 6],
            blob[pos + 7],
        ]) as usize;
        pos += 8;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| IMessageError::Crypto("BackupKeyBag TLV length overflow".into()))?;
        if end > blob.len() {
            return Err(IMessageError::Crypto(
                "truncated BackupKeyBag TLV payload".into(),
            ));
        }
        let val = &blob[pos..end];
        pos = end;

        match tag {
            b"VERS" => bag.version = read_u32_be(val)?,
            b"TYPE" => bag.bag_type = read_u32_be(val)?,
            b"SALT" => bag.salt = val.to_vec(),
            b"ITER" => bag.iter = read_u32_be(val)?,
            b"DPSL" => bag.dpsl = val.to_vec(),
            b"DPIC" => bag.dpic = read_u32_be(val)?,
            b"UUID" => {
                if let Some(prev) = current.take() {
                    if prev.clas.is_some() {
                        bag.class_keys.push(prev);
                    }
                }
                current = Some(BackupClassKeyEntry::default());
            }
            b"CLAS" => {
                let c = read_u32_be(val)?;
                if current.as_ref().is_some_and(|e| e.clas.is_some()) {
                    if let Some(prev) = current.take() {
                        bag.class_keys.push(prev);
                    }
                }
                let entry = current.get_or_insert_with(BackupClassKeyEntry::default);
                entry.clas = Some(c);
            }
            b"WRAP" => {
                let w = read_u32_be(val)?;
                if let Some(entry) = current.as_mut() {
                    if entry.clas.is_some() || !bag.salt.is_empty() {
                        entry.wrap = w;
                    }
                }
            }
            b"KTYP" => {
                let k = read_u32_be(val)?;
                let entry = current.get_or_insert_with(BackupClassKeyEntry::default);
                entry.ktyp = Some(k);
            }
            b"WPKY" => {
                let entry = current.get_or_insert_with(BackupClassKeyEntry::default);
                entry.wpky = Some(val.to_vec());
            }
            _ => {}
        }
    }

    if let Some(last) = current {
        if last.clas.is_some() {
            bag.class_keys.push(last);
        }
    }
    Ok(bag)
}

fn derive_backup_passcode_key(
    password: &str,
    bag: &BackupKeyBag,
) -> Result<Zeroizing<[u8; 32]>> {
    if bag.salt.is_empty() || bag.iter == 0 {
        return Err(IMessageError::Crypto(
            "BackupKeyBag missing SALT or ITER parameters".into(),
        ));
    }
    let mut passcode_key = Zeroizing::new([0u8; 32]);
    if !bag.dpsl.is_empty() && bag.dpic > 0 {
        let mut round1 = Zeroizing::new([0u8; 32]);
        pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &bag.dpsl, bag.dpic, &mut *round1);
        pbkdf2::pbkdf2_hmac::<Sha1>(&*round1, &bag.salt, bag.iter, &mut *passcode_key);
    } else {
        pbkdf2::pbkdf2_hmac::<Sha1>(password.as_bytes(), &bag.salt, bag.iter, &mut *passcode_key);
    }
    Ok(passcode_key)
}

struct UnlockedBackupKeyBag {
    class_keys: HashMap<u32, Zeroizing<Vec<u8>>>,
}

impl UnlockedBackupKeyBag {
    fn unlock(keybag_blob: &[u8], password: &str) -> Result<Self> {
        let bag = parse_backup_keybag(keybag_blob)?;
        let passcode_key = derive_backup_passcode_key(password, &bag)?;
        let mut class_keys = HashMap::new();
        let mut attempted = 0usize;

        for entry in &bag.class_keys {
            let (Some(clas), Some(wpky)) = (entry.clas, entry.wpky.as_deref()) else {
                continue;
            };
            if (entry.wrap & KEYBAG_WRAP_PASSCODE) == 0 {
                continue;
            }
            if wpky.len() < 24 || wpky.len() % 8 != 0 {
                continue;
            }
            attempted += 1;
            if let Ok(unwrapped) = crate::pcs_zone::aes_key_unwrap(&*passcode_key, wpky) {
                class_keys.insert(clas, Zeroizing::new(unwrapped));
            }
        }

        if attempted == 0 || class_keys.is_empty() {
            return Err(IMessageError::Auth(
                "Invalid iPhone backup password (keybag unwrap failed)".into(),
            ));
        }

        Ok(Self { class_keys })
    }

    fn unwrap_file_key(&self, enc_key_blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if enc_key_blob.len() < 28 {
            return Err(IMessageError::Crypto(format!(
                "encrypted backup key blob too short ({} bytes)",
                enc_key_blob.len()
            )));
        }
        let class_id = u32::from_le_bytes([
            enc_key_blob[0],
            enc_key_blob[1],
            enc_key_blob[2],
            enc_key_blob[3],
        ]);
        let class_key = self.class_keys.get(&class_id).ok_or_else(|| {
            IMessageError::Crypto(format!(
                "missing unwrapped class key for protection class {class_id}"
            ))
        })?;
        let wrapped = &enc_key_blob[4..];
        let unwrapped = crate::pcs_zone::aes_key_unwrap(class_key, wrapped)?;
        if unwrapped.len() != 32 {
            return Err(IMessageError::Crypto(format!(
                "unexpected unwrapped file key length {} (expected 32)",
                unwrapped.len()
            )));
        }
        Ok(Zeroizing::new(unwrapped))
    }

    fn decrypt_bytes(
        &self,
        enc_key_blob: &[u8],
        ciphertext: &[u8],
        expected_size: Option<u64>,
        is_sqlite_db: bool,
    ) -> Result<Vec<u8>> {
        if ciphertext.is_empty() {
            return Ok(Vec::new());
        }
        if ciphertext.len() % 16 != 0 {
            return Err(IMessageError::Crypto(format!(
                "encrypted backup file length {} is not a multiple of 16",
                ciphertext.len()
            )));
        }
        let file_key = self.unwrap_file_key(enc_key_blob)?;
        let mut buf = ciphertext.to_vec();
        let iv = [0u8; 16];
        let dec = Aes256CbcDec::new_from_slices(&file_key, &iv)
            .map_err(|e| IMessageError::Crypto(format!("AES-256-CBC init: {e}")))?;
        dec.decrypt_padded_mut::<NoPadding>(&mut buf)
            .map_err(|_| IMessageError::Crypto("AES-256-CBC decrypt failed".into()))?;

        if let Some(sz) = expected_size {
            if let Ok(sz_usize) = usize::try_from(sz) {
                if sz_usize <= buf.len() {
                    buf.truncate(sz_usize);
                }
            }
        } else if is_sqlite_db {
            // If PKCS#7 padding was appended to a page-aligned SQLite file, strip it.
            if buf.len() > 16 && buf.len() % 512 == 16 && buf[buf.len() - 16..].iter().all(|&b| b == 16)
            {
                buf.truncate(buf.len() - 16);
            }
        } else {
            strip_valid_pkcs7_in_place(&mut buf);
        }
        Ok(buf)
    }
}

fn strip_valid_pkcs7_in_place(buf: &mut Vec<u8>) {
    if buf.is_empty() {
        return;
    }
    let pad = *buf.last().unwrap() as usize;
    if (1..=16).contains(&pad)
        && buf.len() >= pad
        && buf[buf.len() - pad..].iter().all(|&b| b as usize == pad)
    {
        buf.truncate(buf.len() - pad);
    }
}

// ---------------------------------------------------------------------------
// Manifest.db / MobileBackup2 metadata & file resolution
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ManifestFileEntry {
    file_id: String,
    encryption_key: Option<Vec<u8>>,
    size: Option<u64>,
}

fn parse_mbfile_metadata(file_bplist: &[u8]) -> (Option<Vec<u8>>, Option<u64>) {
    let val = crate::nsarchive::expand_root(file_bplist)
        .or_else(|_| {
            plist::from_bytes::<plist::Value>(file_bplist)
                .map_err(|e| IMessageError::Plist(format!("MBFile plist: {e}")))
        })
        .ok();
    let Some(dict) = val.as_ref().and_then(plist::Value::as_dictionary) else {
        return (None, None);
    };
    let enc_key = dict
        .get("EncryptionKey")
        .and_then(|v| {
            v.as_data().map(|b| b.to_vec()).or_else(|| {
                v.as_dictionary()
                    .and_then(|d| d.get("NS.data"))
                    .and_then(plist::Value::as_data)
                    .map(|b| b.to_vec())
            })
        });
    let size = dict.get("Size").and_then(|v| {
        v.as_unsigned_integer()
            .or_else(|| v.as_signed_integer().and_then(|i| u64::try_from(i).ok()))
    });
    (enc_key, size)
}

struct IosBackupContext {
    backup_root: PathBuf,
    keybag: Option<UnlockedBackupKeyBag>,
    /// Normalized relative path under `Library/SMS/Attachments/` (lowercased) -> manifest entry.
    sms_attachments: HashMap<String, ManifestFileEntry>,
    sms_db: Option<ManifestFileEntry>,
    addressbook_db: Option<ManifestFileEntry>,
    addressbook_images_db: Option<ManifestFileEntry>,
}

impl IosBackupContext {
    fn resolve_raw_blob_path(&self, file_id: &str) -> Option<PathBuf> {
        let trimmed = file_id.trim();
        if trimmed.len() < 2
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        let sharded = self.backup_root.join(&trimmed[..2]).join(trimmed);
        if sharded.is_file() {
            return Some(sharded);
        }
        let flat = self.backup_root.join(trimmed);
        if flat.is_file() {
            return Some(flat);
        }
        None
    }

    fn read_entry_bytes(&self, entry: &ManifestFileEntry, is_sqlite_db: bool) -> Result<Vec<u8>> {
        let raw_path = self.resolve_raw_blob_path(&entry.file_id).ok_or_else(|| {
            IMessageError::Storage(format!(
                "backup blob {} missing from backup directory",
                entry.file_id
            ))
        })?;
        let raw = std::fs::read(&raw_path)?;
        if let Some(ref keybag) = self.keybag {
            let enc_key = entry.encryption_key.as_deref().ok_or_else(|| {
                IMessageError::Crypto(format!(
                    "encrypted backup entry {} missing EncryptionKey metadata",
                    entry.file_id
                ))
            })?;
            keybag.decrypt_bytes(enc_key, &raw, entry.size, is_sqlite_db)
        } else {
            Ok(raw)
        }
    }

    fn materialize_db(
        &self,
        entry: &ManifestFileEntry,
        tmp_dir: &Path,
        filename: &str,
    ) -> Result<PathBuf> {
        if self.keybag.is_none() {
            if let Some(raw_path) = self.resolve_raw_blob_path(&entry.file_id) {
                return Ok(raw_path);
            }
        }
        let bytes = self.read_entry_bytes(entry, true)?;
        let out = tmp_dir.join(filename);
        write_file_0600(&out, &bytes)?;
        Ok(out)
    }

    fn lookup_attachment(&self, rel_subpath: &str) -> Option<ManifestFileEntry> {
        let key = rel_subpath.to_ascii_lowercase();
        if let Some(found) = self.sms_attachments.get(&key) {
            return Some(found.clone());
        }
        // Fallback for backups without Manifest.db: compute standard SHA-1 fileID.
        if self.keybag.is_none() {
            for domain in ["MediaDomain", "HomeDomain"] {
                let full_key = format!("{domain}-Library/SMS/Attachments/{rel_subpath}");
                let hash = hex::encode(Sha1::digest(full_key.as_bytes()));
                if self.resolve_raw_blob_path(&hash).is_some() {
                    return Some(ManifestFileEntry {
                        file_id: hash,
                        encryption_key: None,
                        size: None,
                    });
                }
            }
        }
        None
    }
}

fn load_manifest_index(
    manifest_conn: &Connection,
    backup_root: &Path,
    keybag: Option<UnlockedBackupKeyBag>,
) -> Result<IosBackupContext> {
    let cols = table_columns(manifest_conn, "Files")?;
    let has_flags = cols.contains("flags");
    let has_file = cols.contains("file");
    let file_col = if has_file { "file" } else { "NULL" };
    let flags_filter = if has_flags { "AND flags = 1" } else { "" };

    let query = format!(
        "SELECT fileID, domain, relativePath, {file_col} FROM Files \
         WHERE (domain IN ('HomeDomain', 'MediaDomain')) {flags_filter} \
         AND (relativePath = 'Library/SMS/sms.db' \
              OR relativePath LIKE 'Library/SMS/Attachments/%' \
              OR relativePath = 'Library/AddressBook/AddressBook.sqlitedb' \
              OR relativePath = 'Library/AddressBook/AddressBookImages.sqlitedb')"
    );

    let mut stmt = manifest_conn
        .prepare(&query)
        .map_err(|e| IMessageError::Storage(format!("Manifest.db query prepare: {e}")))?;

    let mut ctx = IosBackupContext {
        backup_root: backup_root.to_path_buf(),
        keybag,
        sms_attachments: HashMap::new(),
        sms_db: None,
        addressbook_db: None,
        addressbook_images_db: None,
    };

    let rows = stmt
        .query_map([], |row| {
            let file_id: String = row.get(0)?;
            let domain: String = row.get(1)?;
            let rel_path: String = row.get(2)?;
            let file_blob: Option<Vec<u8>> = row.get(3)?;
            Ok((file_id, domain, rel_path, file_blob))
        })
        .map_err(|e| IMessageError::Storage(format!("Manifest.db query: {e}")))?;

    for row_res in rows {
        let Ok((file_id, domain, rel_path, file_blob)) = row_res else {
            continue;
        };
        let (encryption_key, size) = file_blob
            .as_deref()
            .map(parse_mbfile_metadata)
            .unwrap_or((None, None));
        let entry = ManifestFileEntry {
            file_id,
            encryption_key,
            size,
        };
        if domain == "HomeDomain" && rel_path == "Library/SMS/sms.db" {
            ctx.sms_db = Some(entry);
        } else if domain == "HomeDomain" && rel_path == "Library/AddressBook/AddressBook.sqlitedb" {
            ctx.addressbook_db = Some(entry);
        } else if domain == "HomeDomain"
            && rel_path == "Library/AddressBook/AddressBookImages.sqlitedb"
        {
            ctx.addressbook_images_db = Some(entry);
        } else if let Some(sub) = rel_path.strip_prefix("Library/SMS/Attachments/") {
            if let Some(clean_sub) = sanitize_relative_subpath(sub) {
                ctx.sms_attachments
                    .insert(clean_sub.to_ascii_lowercase(), entry);
            }
        }
    }

    Ok(ctx)
}

// ---------------------------------------------------------------------------
// Public entrypoint
// ---------------------------------------------------------------------------

/// Import messages, chats, tapbacks, edits, unsends, attachments, and (for iPhone
/// backups) AddressBook contacts from a macOS `chat.db`, macOS Messages directory,
/// or iPhone local backup (`Manifest.db` / `Manifest.plist`) into [`LocalStore`].
pub fn import_apple_messages(
    source: &Path,
    state_dir: &Path,
    store: &mut LocalStore,
    opts: &AppleImportOptions,
) -> Result<AppleImportSummary> {
    if !source.exists() {
        return Err(IMessageError::Storage(format!(
            "import source does not exist: {}",
            source.display()
        )));
    }
    ensure_dir_0700(state_dir)?;
    let tmp_dir = TempImportDir::create_in(state_dir)?;

    let (source_kind, db_path, attachments_dir, ios_ctx) =
        detect_and_prepare_source(source, tmp_dir.path(), opts)?;

    let conn = open_sqlite_readonly_safe(&db_path, tmp_dir.path(), "messages.db")?;

    let mut summary = AppleImportSummary {
        source_kind,
        chats_imported: 0,
        messages_imported: 0,
        messages_updated: 0,
        tapbacks_imported: 0,
        edits_imported: 0,
        unsends_imported: 0,
        attachments_copied: 0,
        contacts_imported: Vec::new(),
    };

    import_sqlite_messages(
        &conn,
        state_dir,
        store,
        opts,
        attachments_dir.as_deref(),
        ios_ctx.as_ref(),
        &mut summary,
    )?;

    if let Some(ref ctx) = ios_ctx {
        if let Ok(contacts) = import_ios_addressbook(ctx, state_dir, tmp_dir.path()) {
            summary.contacts_imported = contacts;
        }
    }

    Ok(summary)
}

fn detect_and_prepare_source(
    source: &Path,
    tmp_dir: &Path,
    opts: &AppleImportOptions,
) -> Result<(
    AppleImportSourceKind,
    PathBuf,
    Option<PathBuf>,
    Option<IosBackupContext>,
)> {
    if source.is_file() {
        let att_dir = opts.attachments_dir.clone().or_else(|| {
            source
                .parent()
                .map(|p| p.join("Attachments"))
                .filter(|p| p.is_dir())
        });
        return Ok((
            AppleImportSourceKind::MacOsChatDb,
            source.to_path_buf(),
            att_dir,
            None,
        ));
    }

    if !source.is_dir() {
        return Err(IMessageError::Storage(format!(
            "unsupported import source path: {}",
            source.display()
        )));
    }

    // 1. macOS Messages directory (`<dir>/chat.db`)
    let chat_db = source.join("chat.db");
    if chat_db.is_file() {
        let att_dir = opts.attachments_dir.clone().or_else(|| {
            let sibling = source.join("Attachments");
            sibling.is_dir().then_some(sibling)
        });
        return Ok((
            AppleImportSourceKind::MacOsChatDb,
            chat_db,
            att_dir,
            None,
        ));
    }

    // 2. iPhone local backup (`Manifest.db` or `Manifest.plist` + hashed `sms.db`)
    let manifest_db = source.join("Manifest.db");
    let manifest_plist = source.join("Manifest.plist");
    let hashed_sms = source.join(&SMS_DB_FILE_ID[..2]).join(SMS_DB_FILE_ID);
    let flat_sms = source.join(SMS_DB_FILE_ID);

    if !manifest_db.is_file() && !manifest_plist.is_file() && !hashed_sms.is_file() && !flat_sms.is_file()
    {
        return Err(IMessageError::Storage(format!(
            "directory {} does not contain chat.db, Manifest.db, or an iPhone backup",
            source.display()
        )));
    }

    let mut is_encrypted = false;
    let mut plist_dict: Option<plist::Dictionary> = None;
    if manifest_plist.is_file() {
        let val = plist::Value::from_file(&manifest_plist)
            .map_err(|e| IMessageError::Plist(format!("parse Manifest.plist: {e}")))?;
        if let Some(d) = val.into_dictionary() {
            is_encrypted = d
                .get("IsEncrypted")
                .and_then(plist::Value::as_boolean)
                .unwrap_or(false);
            plist_dict = Some(d);
        }
    }

    if is_encrypted {
        let Some(password) = opts.backup_password.as_deref() else {
            return Err(IMessageError::Auth(
                "Encrypted iPhone backup requires backup password".into(),
            ));
        };
        let dict = plist_dict.as_ref().ok_or_else(|| {
            IMessageError::Plist("encrypted backup missing Manifest.plist dictionary".into())
        })?;
        let keybag_blob = dict
            .get("BackupKeyBag")
            .and_then(plist::Value::as_data)
            .ok_or_else(|| {
                IMessageError::Plist("encrypted Manifest.plist missing BackupKeyBag".into())
            })?;
        let manifest_key = dict
            .get("ManifestKey")
            .and_then(plist::Value::as_data)
            .ok_or_else(|| {
                IMessageError::Plist("encrypted Manifest.plist missing ManifestKey".into())
            })?;

        let unlocked = UnlockedBackupKeyBag::unlock(keybag_blob, password)?;
        let enc_manifest = std::fs::read(&manifest_db).map_err(|e| {
            IMessageError::Storage(format!("read encrypted Manifest.db: {e}"))
        })?;
        let dec_manifest = unlocked.decrypt_bytes(manifest_key, &enc_manifest, None, true)?;
        if !dec_manifest.starts_with(b"SQLite format 3\0") {
            return Err(IMessageError::Auth(
                "decrypted Manifest.db is not a valid SQLite database".into(),
            ));
        }
        let dec_manifest_path = tmp_dir.join("Manifest.db");
        write_file_0600(&dec_manifest_path, &dec_manifest)?;
        let manifest_conn =
            open_sqlite_readonly_safe(&dec_manifest_path, tmp_dir, "Manifest-copy.db")?;
        let ctx = load_manifest_index(&manifest_conn, source, Some(unlocked))?;
        let sms_entry = ctx.sms_db.as_ref().ok_or_else(|| {
            IMessageError::Storage("Library/SMS/sms.db not found in encrypted Manifest.db".into())
        })?;
        let sms_path = ctx.materialize_db(sms_entry, tmp_dir, "sms.db")?;
        return Ok((
            AppleImportSourceKind::IosBackupEncrypted,
            sms_path,
            opts.attachments_dir.clone(),
            Some(ctx),
        ));
    }

    // Unencrypted iPhone backup
    let ctx = if manifest_db.is_file() {
        let manifest_conn = open_sqlite_readonly_safe(&manifest_db, tmp_dir, "Manifest.db")?;
        let mut loaded = load_manifest_index(&manifest_conn, source, None)?;
        if loaded.sms_db.is_none()
            && (hashed_sms.is_file() || flat_sms.is_file())
        {
            loaded.sms_db = Some(ManifestFileEntry {
                file_id: SMS_DB_FILE_ID.to_string(),
                encryption_key: None,
                size: None,
            });
        }
        loaded
    } else {
        IosBackupContext {
            backup_root: source.to_path_buf(),
            keybag: None,
            sms_attachments: HashMap::new(),
            sms_db: Some(ManifestFileEntry {
                file_id: SMS_DB_FILE_ID.to_string(),
                encryption_key: None,
                size: None,
            }),
            addressbook_db: Some(ManifestFileEntry {
                file_id: ADDRESSBOOK_DB_FILE_ID.to_string(),
                encryption_key: None,
                size: None,
            }),
            addressbook_images_db: Some(ManifestFileEntry {
                file_id: ADDRESSBOOK_IMAGES_DB_FILE_ID.to_string(),
                encryption_key: None,
                size: None,
            }),
        }
    };

    let sms_entry = ctx.sms_db.as_ref().ok_or_else(|| {
        IMessageError::Storage("Library/SMS/sms.db not found in iPhone backup".into())
    })?;
    let sms_path = ctx.materialize_db(sms_entry, tmp_dir, "sms.db")?;
    Ok((
        AppleImportSourceKind::IosBackupUnencrypted,
        sms_path,
        opts.attachments_dir.clone(),
        Some(ctx),
    ))
}

// ---------------------------------------------------------------------------
// Safe read-only SQLite opening (with WAL-safe copy fallback)
// ---------------------------------------------------------------------------

fn open_sqlite_readonly_safe(path: &Path, tmp_dir: &Path, copy_name: &str) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if let Ok(conn) = Connection::open_with_flags(path, flags) {
        if conn
            .query_row("SELECT 1 FROM sqlite_master LIMIT 1", [], |r| r.get::<_, i64>(0))
            .is_ok()
        {
            return Ok(conn);
        }
    }

    // Fallback: copy DB (plus sibling -wal and -shm if present) into private 0700 tmp_dir.
    let copy_path = tmp_dir.join(copy_name);
    copy_file_0600(path, &copy_path)?;
    for suffix in ["-wal", "-shm"] {
        let mut src_os = path.as_os_str().to_os_string();
        src_os.push(suffix);
        let src_sidecar = PathBuf::from(src_os);
        if src_sidecar.is_file() {
            let mut dst_os = copy_path.as_os_str().to_os_string();
            dst_os.push(suffix);
            let _ = copy_file_0600(&src_sidecar, &PathBuf::from(dst_os));
        }
    }

    if let Ok(conn) = Connection::open_with_flags(&copy_path, flags) {
        if conn
            .query_row("SELECT 1 FROM sqlite_master LIMIT 1", [], |r| r.get::<_, i64>(0))
            .is_ok()
        {
            return Ok(conn);
        }
    }

    // Last resort on the private copy: open read-write so SQLite can recover WAL journal.
    let rw_flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(&copy_path, rw_flags)
        .map_err(|e| IMessageError::Storage(format!("open sqlite {}: {e}", path.display())))?;
    conn.query_row("SELECT 1 FROM sqlite_master LIMIT 1", [], |r| r.get::<_, i64>(0))
        .map_err(|e| IMessageError::Storage(format!("verify sqlite {}: {e}", path.display())))?;
    Ok(conn)
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| IMessageError::Storage(format!("PRAGMA table_info({table}): {e}")))?;
    let mut cols = HashSet::new();
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| IMessageError::Storage(format!("read table_info({table}): {e}")))?;
    for col in rows.flatten() {
        cols.insert(col);
    }
    Ok(cols)
}

fn select_col<'a>(cols: &HashSet<String>, name: &'a str) -> &'a str {
    if cols.contains(name) {
        name
    } else {
        "NULL"
    }
}

// ---------------------------------------------------------------------------
// Normalization & timestamp helpers
// ---------------------------------------------------------------------------

/// Normalize a raw Apple Messages handle (phone number, email, or `E:`/`P:`
/// account login) into canonical `tel:` or `mailto:` URI form matching
/// `store.rs` / `cloud_records.rs`.
pub(crate) fn normalize_apple_handle(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Strip Apple's `E:` / `P:` / `D:` account_login prefixes when present.
    let stripped = trimmed
        .strip_prefix("E:")
        .or_else(|| trimmed.strip_prefix("P:"))
        .or_else(|| trimmed.strip_prefix("e:"))
        .or_else(|| trimmed.strip_prefix("p:"))
        .map(str::trim)
        .unwrap_or(trimmed);

    let lower = stripped.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("mailto:") {
        let email = rest.trim();
        return if email.is_empty() {
            String::new()
        } else {
            format!("mailto:{email}")
        };
    }
    if lower.starts_with("tel:") {
        let phone_raw = stripped[4..].trim();
        let digits: String = phone_raw
            .chars()
            .filter(|c| c.is_ascii_digit() || *c == '+')
            .collect();
        return if digits.is_empty() {
            String::new()
        } else {
            format!("tel:{digits}")
        };
    }
    if stripped.contains('@') {
        return format!("mailto:{}", stripped.to_ascii_lowercase());
    }
    if stripped.starts_with('+')
        || (stripped.len() >= 7
            && stripped
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b' ' | b'-' | b'(' | b')' | b'.')))
    {
        let digits: String = stripped
            .chars()
            .filter(|c| c.is_ascii_digit() || *c == '+')
            .collect();
        if !digits.is_empty() {
            if digits.starts_with('+') {
                return format!("tel:{digits}");
            }
            return format!("tel:+{digits}");
        }
    }
    stripped.to_string()
}

/// Convert an Apple Cocoa timestamp (seconds or nanoseconds since 2001-01-01)
/// into Unix epoch nanoseconds.
pub(crate) fn cocoa_date_to_unix_ns(raw: i64) -> Option<u64> {
    if raw <= 0 {
        return None;
    }
    let val = raw as u64;
    if val > 1_000_000_000_000 {
        Some(val.saturating_add(APPLE_EPOCH_OFFSET_NS))
    } else {
        Some(
            val.saturating_add(APPLE_EPOCH_OFFSET_SECS)
                .saturating_mul(1_000_000_000),
        )
    }
}

fn cocoa_float_to_unix_ns(raw: f64) -> Option<u64> {
    if !raw.is_finite() || raw <= 0.0 {
        return None;
    }
    if raw > 1_000_000_000_000.0 {
        Some((raw as u64).saturating_add(APPLE_EPOCH_OFFSET_NS))
    } else {
        let secs = raw + (APPLE_EPOCH_OFFSET_SECS as f64);
        Some((secs * 1_000_000_000.0) as u64)
    }
}

fn read_sql_cocoa_ts(row: &rusqlite::Row<'_>, idx: usize) -> Option<u64> {
    match row.get_ref(idx).ok()? {
        rusqlite::types::ValueRef::Integer(i) => cocoa_date_to_unix_ns(i),
        rusqlite::types::ValueRef::Real(f) => cocoa_float_to_unix_ns(f),
        _ => None,
    }
}

fn clean_message_text(raw: &str) -> Option<String> {
    if raw.contains('\u{fffc}') {
        let cleaned = raw.replace('\u{fffc}', "");
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    } else if raw.is_empty() {
        None
    } else {
        Some(raw.to_string())
    }
}

fn parse_part_index_from_assoc_guid(raw: &str) -> u64 {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("p:") {
        if let Some((idx_str, _)) = rest.split_once('/') {
            if let Ok(idx) = idx_str.trim().parse::<u64>() {
                return idx;
            }
        }
    }
    0
}

fn tapback_label_and_removed(
    assoc_type: i64,
    assoc_emoji: Option<&str>,
    fallback_text: Option<&str>,
) -> Option<(String, bool)> {
    let removed = match assoc_type {
        2000..=2006 => false,
        3000..=3006 => true,
        _ => return None,
    };
    let code = if removed { assoc_type - 1000 } else { assoc_type };
    let label = match code {
        2000 => "love".to_string(),
        2001 => "like".to_string(),
        2002 => "dislike".to_string(),
        2003 => "laugh".to_string(),
        2004 => "emphasize".to_string(),
        2005 => "question".to_string(),
        2006 => {
            let emoji = assoc_emoji
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    fallback_text
                        .and_then(crate::msgtext::extract_tapback_emoji_from_text)
                });
            match emoji {
                Some(e) => format!("emoji:{e}"),
                None => "emoji".to_string(),
            }
        }
        _ => return None,
    };
    Some((label, removed))
}

/// Parse `message_summary_info` binary plist for edit history (`ec`) and
/// retracted part indices (`rp`).
fn parse_message_summary_info(blob: &[u8]) -> (Vec<StoredEdit>, bool) {
    let Ok(val) = plist::from_bytes::<plist::Value>(blob) else {
        return (Vec::new(), false);
    };
    let Some(dict) = val.as_dictionary() else {
        return (Vec::new(), false);
    };

    let has_retracted_parts = dict
        .get("rp")
        .and_then(plist::Value::as_array)
        .is_some_and(|arr| !arr.is_empty());

    let mut edits = Vec::new();
    if let Some(ec_dict) = dict.get("ec").and_then(plist::Value::as_dictionary) {
        let mut keys: Vec<&String> = ec_dict.keys().collect();
        keys.sort();
        for part_key in keys {
            let part_index = part_key.parse::<u64>().unwrap_or(0);
            let Some(entries) = ec_dict.get(part_key).and_then(plist::Value::as_array) else {
                continue;
            };
            for item in entries {
                let Some(entry_dict) = item.as_dictionary() else {
                    continue;
                };
                let text = entry_dict.get("t").and_then(|v| match v {
                    plist::Value::String(s) => clean_message_text(s),
                    plist::Value::Data(b) => crate::msgtext::parse_streamtyped_text(b)
                        .and_then(|s| clean_message_text(&s))
                        .or_else(|| std::str::from_utf8(b).ok().and_then(clean_message_text)),
                    _ => None,
                });
                let Some(text) = text else {
                    continue;
                };
                let timestamp_ns = entry_dict.get("d").and_then(|v| match v {
                    plist::Value::Date(d) => {
                        let st: std::time::SystemTime = (*d).into();
                        st.duration_since(UNIX_EPOCH)
                            .ok()
                            .map(|dur| dur.as_nanos() as u64)
                    }
                    plist::Value::Integer(i) => i.as_signed().and_then(cocoa_date_to_unix_ns),
                    plist::Value::Real(f) => cocoa_float_to_unix_ns(*f),
                    _ => None,
                });
                if !edits
                    .iter()
                    .any(|e: &StoredEdit| e.text == text && e.part_index == part_index)
                {
                    edits.push(StoredEdit {
                        text,
                        part_index,
                        timestamp_ns,
                    });
                }
            }
        }
    }

    (edits, has_retracted_parts)
}

// ---------------------------------------------------------------------------
// Core chat.db / sms.db SQLite importer
// ---------------------------------------------------------------------------

struct ChatInfo {
    canonical_id: String,
    is_group: bool,
    participants: Vec<String>,
}

struct AttachmentRow {
    guid: String,
    raw_filename: Option<String>,
    mime_type: Option<String>,
    uti: Option<String>,
    transfer_name: Option<String>,
    total_bytes: Option<u64>,
}

struct QueuedTapback {
    tapback_msg_guid: String,
    target_guid: String,
    reaction: StoredReaction,
}

fn import_sqlite_messages(
    conn: &Connection,
    state_dir: &Path,
    store: &mut LocalStore,
    opts: &AppleImportOptions,
    attachments_dir: Option<&Path>,
    ios_ctx: Option<&IosBackupContext>,
    summary: &mut AppleImportSummary,
) -> Result<()> {
    let self_norm = opts
        .self_handle
        .as_deref()
        .map(normalize_apple_handle)
        .filter(|s| !s.is_empty());

    // 1. Load handle table (ROWID -> normalized URI)
    let mut handles: HashMap<i64, String> = HashMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT ROWID, id FROM handle")
            .map_err(|e| IMessageError::Storage(format!("query handle table: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?))
            })
            .map_err(|e| IMessageError::Storage(format!("read handle rows: {e}")))?;
        for r in rows.flatten() {
            if let Some(raw_id) = r.1 {
                let norm = normalize_apple_handle(&raw_id);
                if !norm.is_empty() {
                    handles.insert(r.0, norm);
                }
            }
        }
    }

    // 2. Load chat_handle_join (chat_id -> Vec<normalized handle>)
    let mut chat_handles: HashMap<i64, Vec<String>> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT chat_id, handle_id FROM chat_handle_join") {
        if let Ok(rows) = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        }) {
            for r in rows.flatten() {
                if let Some(h) = handles.get(&r.1) {
                    let list = chat_handles.entry(r.0).or_default();
                    if !list.iter().any(|existing| existing.eq_ignore_ascii_case(h)) {
                        list.push(h.clone());
                    }
                }
            }
        }
    }

    // 3. Load chat table with dynamic schema probing
    let chat_cols = table_columns(conn, "chat")?;
    let chat_sql = format!(
        "SELECT ROWID, {guid}, {ident}, {dname}, {gid}, {style} FROM chat",
        guid = select_col(&chat_cols, "guid"),
        ident = select_col(&chat_cols, "chat_identifier"),
        dname = select_col(&chat_cols, "display_name"),
        gid = select_col(&chat_cols, "group_id"),
        style = select_col(&chat_cols, "style"),
    );

    let mut chats: HashMap<i64, ChatInfo> = HashMap::new();
    let mut seen_canonical_chats: HashSet<String> = HashSet::new();
    {
        let mut stmt = conn
            .prepare(&chat_sql)
            .map_err(|e| IMessageError::Storage(format!("query chat table: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                ))
            })
            .map_err(|e| IMessageError::Storage(format!("read chat rows: {e}")))?;

        for row_res in rows {
            let Ok((rowid, guid_opt, ident_opt, dname_opt, gid_opt, style_opt)) = row_res else {
                continue;
            };
            let guid = guid_opt.unwrap_or_default();
            let ident = ident_opt.unwrap_or_default();
            let group_id = gid_opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let display_name = dname_opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let mut participants = chat_handles.remove(&rowid).unwrap_or_default();
            let non_self_count = participants
                .iter()
                .filter(|p| {
                    self_norm
                        .as_deref()
                        .is_none_or(|me| !p.eq_ignore_ascii_case(me))
                })
                .count();

            let is_group = style_opt == Some(43)
                || guid.contains(";+;")
                || (style_opt != Some(45) && non_self_count > 1);

            let canonical_id = if is_group {
                group_id
                    .clone()
                    .or_else(|| {
                        let t = ident.trim();
                        (!t.is_empty()).then(|| t.to_string())
                    })
                    .or_else(|| {
                        guid.split_once(";+;")
                            .map(|(_, r)| r.trim().to_string())
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or_else(|| guid.trim().to_string())
            } else {
                let peer_from_ident = {
                    let t = ident.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(normalize_apple_handle(t))
                    }
                };
                let peer_from_guid = guid
                    .split_once(";-;")
                    .map(|(_, p)| normalize_apple_handle(p))
                    .filter(|s| !s.is_empty());
                let peer_from_parts = participants
                    .iter()
                    .find(|p| {
                        self_norm
                            .as_deref()
                            .is_none_or(|me| !p.eq_ignore_ascii_case(me))
                    })
                    .cloned();

                peer_from_ident
                    .or(peer_from_guid)
                    .or(peer_from_parts)
                    .unwrap_or_else(|| normalize_apple_handle(&guid))
            };

            if canonical_id.is_empty() {
                continue;
            }
            if !is_group
                && participants.is_empty()
                && (canonical_id.starts_with("tel:") || canonical_id.starts_with("mailto:"))
            {
                participants.push(canonical_id.clone());
            }

            store.upsert_conversation_metadata(
                &canonical_id,
                display_name,
                &participants,
                if is_group {
                    group_id.as_deref()
                } else {
                    None
                },
            );
            seen_canonical_chats.insert(canonical_id.clone());
            chats.insert(
                rowid,
                ChatInfo {
                    canonical_id,
                    is_group,
                    participants,
                },
            );
        }
    }
    summary.chats_imported = seen_canonical_chats.len();

    // 4. Load chat_message_join (message_id -> chat_id)
    let mut msg_to_chat: HashMap<i64, i64> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT chat_id, message_id FROM chat_message_join") {
        if let Ok(rows) = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        }) {
            for r in rows.flatten() {
                msg_to_chat.insert(r.1, r.0);
            }
        }
    }

    // 5. Load attachment table + message_attachment_join
    let mut attachments_by_id: HashMap<i64, AttachmentRow> = HashMap::new();
    let att_cols = table_columns(conn, "attachment").unwrap_or_default();
    if !att_cols.is_empty() {
        let att_sql = format!(
            "SELECT ROWID, {guid}, {filename}, {mime}, {uti}, {tname}, {bytes} FROM attachment",
            guid = select_col(&att_cols, "guid"),
            filename = select_col(&att_cols, "filename"),
            mime = select_col(&att_cols, "mime_type"),
            uti = select_col(&att_cols, "uti"),
            tname = select_col(&att_cols, "transfer_name"),
            bytes = select_col(&att_cols, "total_bytes"),
        );
        if let Ok(mut stmt) = conn.prepare(&att_sql) {
            if let Ok(rows) = stmt.query_map([], |row| {
                let rowid: i64 = row.get(0)?;
                let guid: Option<String> = row.get(1)?;
                let filename: Option<String> = row.get(2)?;
                let mime_type: Option<String> = row.get(3)?;
                let uti: Option<String> = row.get(4)?;
                let transfer_name: Option<String> = row.get(5)?;
                let total_bytes: Option<i64> = row.get(6)?;
                Ok((
                    rowid,
                    AttachmentRow {
                        guid: guid
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| format!("ATT-{rowid}")),
                        raw_filename: filename,
                        mime_type: mime_type.filter(|s| !s.trim().is_empty()),
                        uti: uti.filter(|s| !s.trim().is_empty()),
                        transfer_name: transfer_name.filter(|s| !s.trim().is_empty()),
                        total_bytes: total_bytes.and_then(|v| u64::try_from(v).ok()),
                    },
                ))
            }) {
                for r in rows.flatten() {
                    attachments_by_id.insert(r.0, r.1);
                }
            }
        }
    }

    let mut msg_attachments: HashMap<i64, Vec<i64>> = HashMap::new();
    if let Ok(mut stmt) =
        conn.prepare("SELECT message_id, attachment_id FROM message_attachment_join")
    {
        if let Ok(rows) = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        }) {
            for r in rows.flatten() {
                msg_attachments.entry(r.0).or_default().push(r.1);
            }
        }
    }

    let att_dest_dir = if opts.copy_attachments {
        let dir = state_dir.join("attachments");
        ensure_dir_0700(&dir)?;
        Some(dir)
    } else {
        None
    };

    // 6. Query message table dynamically
    let msg_cols = table_columns(conn, "message")?;
    let msg_sql = format!(
        "SELECT ROWID, {guid}, {text}, {attr_body}, {handle_id}, {date}, {is_from_me}, \
         {subject}, {date_deliv}, {date_read}, {date_played}, {date_edited}, {date_retracted}, \
         {is_deliv}, {is_read}, {is_played}, {is_audio}, \
         {assoc_guid}, {assoc_type}, {assoc_emoji}, \
         {thread_orig}, {effect}, {balloon_id}, {payload}, {summary_info}, {account} \
         FROM message ORDER BY {date_order} ASC, ROWID ASC",
        guid = select_col(&msg_cols, "guid"),
        text = select_col(&msg_cols, "text"),
        attr_body = select_col(&msg_cols, "attributedBody"),
        handle_id = select_col(&msg_cols, "handle_id"),
        date = select_col(&msg_cols, "date"),
        is_from_me = select_col(&msg_cols, "is_from_me"),
        subject = select_col(&msg_cols, "subject"),
        date_deliv = select_col(&msg_cols, "date_delivered"),
        date_read = select_col(&msg_cols, "date_read"),
        date_played = select_col(&msg_cols, "date_played"),
        date_edited = select_col(&msg_cols, "date_edited"),
        date_retracted = select_col(&msg_cols, "date_retracted"),
        is_deliv = select_col(&msg_cols, "is_delivered"),
        is_read = select_col(&msg_cols, "is_read"),
        is_played = select_col(&msg_cols, "is_played"),
        is_audio = select_col(&msg_cols, "is_audio_message"),
        assoc_guid = select_col(&msg_cols, "associated_message_guid"),
        assoc_type = select_col(&msg_cols, "associated_message_type"),
        assoc_emoji = select_col(&msg_cols, "associated_message_emoji"),
        thread_orig = select_col(&msg_cols, "thread_originator_guid"),
        effect = select_col(&msg_cols, "expressive_send_style_id"),
        balloon_id = select_col(&msg_cols, "balloon_bundle_id"),
        payload = select_col(&msg_cols, "payload_data"),
        summary_info = select_col(&msg_cols, "message_summary_info"),
        account = select_col(&msg_cols, "account"),
        date_order = if msg_cols.contains("date") { "date" } else { "ROWID" },
    );

    let mut queued_tapbacks: Vec<QueuedTapback> = Vec::new();
    {
        let mut stmt = conn
            .prepare(&msg_sql)
            .map_err(|e| IMessageError::Storage(format!("query message table: {e}")))?;

        let mut rows = stmt
            .query([])
            .map_err(|e| IMessageError::Storage(format!("execute message query: {e}")))?;

        while let Some(row) = rows
            .next()
            .map_err(|e| IMessageError::Storage(format!("step message row: {e}")))?
        {
            let rowid: i64 = row.get(0).unwrap_or(0);
            let Some(raw_guid) = row
                .get::<_, Option<String>>(1)
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let guid = raw_guid.to_uppercase();

            let raw_text: Option<String> = row.get(2).ok().flatten();
            let raw_attr_body: Option<Vec<u8>> = row.get(3).ok().flatten();
            let handle_id: i64 = row.get::<_, Option<i64>>(4).ok().flatten().unwrap_or(0);
            let timestamp_ns = read_sql_cocoa_ts(row, 5);
            let is_from_me = row.get::<_, Option<i64>>(6).ok().flatten().unwrap_or(0) != 0;
            let subject = row
                .get::<_, Option<String>>(7)
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let date_delivered_ns = read_sql_cocoa_ts(row, 8);
            let date_read_ns = read_sql_cocoa_ts(row, 9);
            let date_played_ns = read_sql_cocoa_ts(row, 10);
            let date_edited_ns = read_sql_cocoa_ts(row, 11);
            let date_retracted_ns = read_sql_cocoa_ts(row, 12);
            let is_delivered = row.get::<_, Option<i64>>(13).ok().flatten().unwrap_or(0) != 0;
            let is_read = row.get::<_, Option<i64>>(14).ok().flatten().unwrap_or(0) != 0;
            let is_played = row.get::<_, Option<i64>>(15).ok().flatten().unwrap_or(0) != 0;
            let is_audio_message = row.get::<_, Option<i64>>(16).ok().flatten().unwrap_or(0) != 0;
            let assoc_guid_raw: Option<String> = row.get(17).ok().flatten();
            let assoc_type: i64 = row.get::<_, Option<i64>>(18).ok().flatten().unwrap_or(0);
            let assoc_emoji: Option<String> = row.get(19).ok().flatten();
            let thread_orig_raw: Option<String> = row.get(20).ok().flatten();
            let effect_id = row
                .get::<_, Option<String>>(21)
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let balloon_bundle_id = row
                .get::<_, Option<String>>(22)
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let payload_data: Option<Vec<u8>> = row.get(23).ok().flatten();
            let summary_info_blob: Option<Vec<u8>> = row.get(24).ok().flatten();
            let account_raw: Option<String> = row.get(25).ok().flatten();

            // Extract message text: prefer non-empty `text`, else `attributedBody`.
            let mut body_text = raw_text
                .as_deref()
                .and_then(clean_message_text)
                .or_else(|| {
                    raw_attr_body
                        .as_deref()
                        .and_then(crate::msgtext::parse_streamtyped_text)
                        .and_then(|s| clean_message_text(&s))
                });

            // Resolve chat_id and sender
            let chat_info = msg_to_chat.get(&rowid).and_then(|cid| chats.get(cid));
            let handle_uri = handles.get(&handle_id).cloned();

            let chat_id = if let Some(ci) = chat_info {
                ci.canonical_id.clone()
            } else if let Some(ref h) = handle_uri {
                h.clone()
            } else {
                "unknown".to_string()
            };

            let sender = if is_from_me {
                self_norm
                    .clone()
                    .or_else(|| {
                        account_raw
                            .as_deref()
                            .map(normalize_apple_handle)
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or_default()
            } else {
                handle_uri
                    .or_else(|| {
                        chat_info.and_then(|ci| {
                            if !ci.is_group {
                                Some(ci.canonical_id.clone())
                            } else {
                                ci.participants.first().cloned()
                            }
                        })
                    })
                    .unwrap_or_default()
            };

            // Tapbacks (`associated_message_type` 2000..=2006 / 3000..=3006)
            if let Some(ref ag_raw) = assoc_guid_raw {
                if let Some((label, removed)) =
                    tapback_label_and_removed(assoc_type, assoc_emoji.as_deref(), body_text.as_deref())
                {
                    let target_guid = crate::msgtext::strip_associated_guid_prefix(ag_raw);
                    if !target_guid.is_empty() {
                        let part_index = parse_part_index_from_assoc_guid(ag_raw);
                        let reactor = if sender.is_empty() {
                            if is_from_me {
                                self_norm.clone()
                            } else {
                                Some(chat_id.clone())
                            }
                        } else {
                            Some(sender.clone())
                        };
                        queued_tapbacks.push(QueuedTapback {
                            tapback_msg_guid: guid,
                            target_guid: target_guid.to_uppercase(),
                            reaction: StoredReaction {
                                sender: reactor,
                                reaction_label: label,
                                part_index,
                                removed,
                                timestamp_ns,
                            },
                        });
                        continue;
                    }
                }
            }

            // Parse edit/unsend metadata from `message_summary_info` + date columns
            let (mut edits, has_retracted_parts) = summary_info_blob
                .as_deref()
                .map(parse_message_summary_info)
                .unwrap_or((Vec::new(), false));

            let unsent = date_retracted_ns.is_some()
                || (has_retracted_parts && body_text.is_none());
            if unsent {
                body_text = None;
                summary.unsends_imported += 1;
            } else if let Some(edit_ts) = date_edited_ns {
                if let Some(ref cur_text) = body_text {
                    if !edits.iter().any(|e| e.text == *cur_text && e.part_index == 0) {
                        edits.push(StoredEdit {
                            text: cur_text.clone(),
                            part_index: 0,
                            timestamp_ns: Some(edit_ts),
                        });
                    }
                }
            }
            if !unsent && (!edits.is_empty() || date_edited_ns.is_some()) {
                summary.edits_imported += 1;
            }

            // Inline reply target
            let reply_to_guid = thread_orig_raw
                .as_deref()
                .map(crate::msgtext::strip_associated_guid_prefix)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_uppercase);

            // Balloon payload
            let balloon_payload_b64 = payload_data
                .filter(|b| !b.is_empty() && b.len() <= MAX_STORED_BALLOON_BYTES)
                .map(|b| base64::engine::general_purpose::STANDARD.encode(b));

            // Receipts (outgoing)
            let delivered_by = if is_from_me && (is_delivered || date_delivered_ns.is_some()) {
                vec![chat_id.clone()]
            } else {
                Vec::new()
            };
            let read_by = if is_from_me && (is_read || date_read_ns.is_some()) {
                vec![chat_id.clone()]
            } else {
                Vec::new()
            };
            let played_by = if is_from_me && (is_played || date_played_ns.is_some()) {
                vec![chat_id.clone()]
            } else {
                Vec::new()
            };

            // Attachments
            let mut stored_attachments = Vec::new();
            if let Some(att_ids) = msg_attachments.get(&rowid) {
                for att_id in att_ids {
                    let Some(att_row) = attachments_by_id.get(att_id) else {
                        continue;
                    };
                    let display_filename = att_row
                        .transfer_name
                        .clone()
                        .or_else(|| {
                            att_row
                                .raw_filename
                                .as_deref()
                                .and_then(extract_basename)
                        });
                    let mut local_path = None;
                    if let Some(ref dest_dir) = att_dest_dir {
                        if let Some((copied_path, did_copy)) = copy_attachment_safely(
                            att_row,
                            display_filename.as_deref(),
                            dest_dir,
                            attachments_dir,
                            ios_ctx,
                        ) {
                            if did_copy {
                                summary.attachments_copied += 1;
                            }
                            local_path = Some(copied_path.to_string_lossy().into_owned());
                        }
                    }

                    stored_attachments.push(StoredAttachment {
                        guid: att_row.guid.clone(),
                        filename: display_filename,
                        mime_type: att_row.mime_type.clone(),
                        uti: att_row.uti.clone(),
                        mmcs_url: None,
                        mmcs_owner: None,
                        size: att_row.total_bytes,
                        local_path,
                        mmcs_signature_hex: None,
                        decryption_key_hex: None,
                        has_cloud_asset: None,
                    });
                }
            }

            let stored = StoredMessage {
                guid,
                chat_id,
                sender,
                text: body_text,
                subject,
                timestamp_ns,
                is_from_me,
                verified: None,
                reply_to_guid,
                effect_id,
                is_audio_message,
                attachments: stored_attachments,
                reactions: Vec::new(),
                edits,
                unsent,
                delivered_by,
                read_by,
                played_by,
                balloon_bundle_id,
                balloon_payload_b64,
            };

            if store.merge_cloud_message(stored) {
                summary.messages_imported += 1;
            } else {
                summary.messages_updated += 1;
            }
        }
    }

    // 7. Apply queued tapbacks after all regular messages are inserted
    for tb in queued_tapbacks {
        store.remove_message(&tb.tapback_msg_guid);
        if store.add_reaction(&tb.target_guid, tb.reaction) {
            summary.tapbacks_imported += 1;
        }
    }
    store.resolve_pending_cloud_tapbacks();
    store.link_all_cloud_attachments();

    Ok(())
}

// ---------------------------------------------------------------------------
// Safe attachment lookup & copy
// ---------------------------------------------------------------------------

/// Extract the validated relative subpath under `Attachments/` from a macOS or
/// iOS attachment `filename` column, rejecting any `..` or root escape.
fn extract_attachments_subpath(raw_filename: &str) -> Option<String> {
    let normalized = raw_filename.replace('\\', "/");
    let trimmed = normalized.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }

    let tail = if let Some(rest) = trimmed.strip_prefix("~/Library/Messages/Attachments/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("~/Library/SMS/Attachments/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("/var/mobile/Library/SMS/Attachments/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("Library/SMS/Attachments/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("Library/Messages/Attachments/") {
        rest
    } else if let Some(idx) = trimmed.find("/Attachments/") {
        &trimmed[idx + "/Attachments/".len()..]
    } else if !trimmed.starts_with('/') && !trimmed.starts_with('~') {
        trimmed
    } else {
        return None;
    };

    sanitize_relative_subpath(tail)
}

fn sanitize_relative_subpath(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str()?;
                if s.is_empty() || s == "." || s == ".." {
                    return None;
                }
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn extract_basename(raw_path: &str) -> Option<String> {
    let normalized = raw_path.replace('\\', "/");
    let name = normalized.rsplit('/').next()?.trim();
    if name.is_empty() || name == "." || name == ".." {
        None
    } else {
        Some(name.to_string())
    }
}

fn sanitize_filename_component(raw: &str, fallback: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(max_len).collect()
    }
}

/// Resolve and copy one attachment into `<state_dir>/attachments/` with `0600`
/// permissions. Returns `Some((dest_path, did_copy))` where `did_copy` is
/// `false` if an existing destination with the same size was reused.
fn copy_attachment_safely(
    att_row: &AttachmentRow,
    display_name: Option<&str>,
    dest_dir: &Path,
    attachments_dir: Option<&Path>,
    ios_ctx: Option<&IosBackupContext>,
) -> Option<(PathBuf, bool)> {
    let raw_filename = att_row.raw_filename.as_deref()?;
    let rel_subpath = extract_attachments_subpath(raw_filename)?;

    let safe_guid = sanitize_filename_component(&att_row.guid, "att", 64);
    let safe_name = sanitize_filename_component(
        display_name.unwrap_or("attachment.bin"),
        "attachment.bin",
        120,
    );
    let dest_fname = format!("{safe_guid}_{safe_name}");
    let mut comps = Path::new(&dest_fname).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => return None,
    }
    let dest_path = dest_dir.join(&dest_fname);
    if dest_path.parent() != Some(dest_dir) {
        return None;
    }

    // 1. Try local Attachments directory (macOS chat.db or explicit --attachments-dir)
    if let Some(base_dir) = attachments_dir {
        let candidate = base_dir.join(&rel_subpath);
        if candidate.is_file() {
            let base_canon = base_dir.canonicalize().ok()?;
            let cand_canon = candidate.canonicalize().ok()?;
            if !cand_canon.starts_with(&base_canon) {
                return None;
            }
            let src_len = std::fs::metadata(&cand_canon).ok()?.len();
            if let Ok(existing_meta) = std::fs::metadata(&dest_path) {
                if existing_meta.is_file() && existing_meta.len() == src_len {
                    return Some((dest_path, false));
                }
            }
            copy_file_0600(&cand_canon, &dest_path).ok()?;
            return Some((dest_path, true));
        }
    }

    // 2. Try iPhone backup Manifest.db / hashed blob lookup
    if let Some(ctx) = ios_ctx {
        let entry = ctx.lookup_attachment(&rel_subpath)?;
        if ctx.keybag.is_none() {
            let raw_blob = ctx.resolve_raw_blob_path(&entry.file_id)?;
            let src_len = std::fs::metadata(&raw_blob).ok()?.len();
            if let Ok(existing_meta) = std::fs::metadata(&dest_path) {
                if existing_meta.is_file() && existing_meta.len() == src_len {
                    return Some((dest_path, false));
                }
            }
            copy_file_0600(&raw_blob, &dest_path).ok()?;
            return Some((dest_path, true));
        } else {
            if let Some(expected_sz) = entry.size {
                if let Ok(existing_meta) = std::fs::metadata(&dest_path) {
                    if existing_meta.is_file() && existing_meta.len() == expected_sz {
                        return Some((dest_path, false));
                    }
                }
            }
            let bytes = ctx.read_entry_bytes(&entry, false).ok()?;
            if let Ok(existing_meta) = std::fs::metadata(&dest_path) {
                if existing_meta.is_file() && existing_meta.len() == bytes.len() as u64 {
                    return Some((dest_path, false));
                }
            }
            write_file_0600(&dest_path, &bytes).ok()?;
            return Some((dest_path, true));
        }
    }

    None
}

// ---------------------------------------------------------------------------
// iPhone Backup AddressBook + Avatars importer
// ---------------------------------------------------------------------------

fn import_ios_addressbook(
    ctx: &IosBackupContext,
    state_dir: &Path,
    tmp_dir: &Path,
) -> Result<Vec<ImportedContact>> {
    let Some(ref ab_entry) = ctx.addressbook_db else {
        return Ok(Vec::new());
    };
    let Ok(ab_path) = ctx.materialize_db(ab_entry, tmp_dir, "AddressBook.sqlitedb") else {
        return Ok(Vec::new());
    };
    let conn = open_sqlite_readonly_safe(&ab_path, tmp_dir, "AddressBook-copy.sqlitedb")?;

    let person_cols = table_columns(&conn, "ABPerson")?;
    let mv_cols = table_columns(&conn, "ABMultiValue")?;
    if person_cols.is_empty() || mv_cols.is_empty() {
        return Ok(Vec::new());
    }

    // Load avatars from AddressBookImages.sqlitedb if present
    let mut avatars_by_record: HashMap<i64, Vec<u8>> = HashMap::new();
    if let Some(ref img_entry) = ctx.addressbook_images_db {
        if let Ok(img_path) =
            ctx.materialize_db(img_entry, tmp_dir, "AddressBookImages.sqlitedb")
        {
            if let Ok(img_conn) =
                open_sqlite_readonly_safe(&img_path, tmp_dir, "AddressBookImages-copy.sqlitedb")
            {
                for tbl in ["ABFullSizeImage", "ABThumbnailImage"] {
                    let cols = table_columns(&img_conn, tbl).unwrap_or_default();
                    if cols.contains("record_id") && cols.contains("data") {
                        let sql = format!("SELECT record_id, data FROM {tbl} WHERE data IS NOT NULL");
                        if let Ok(mut stmt) = img_conn.prepare(&sql) {
                            if let Ok(rows) = stmt.query_map([], |row| {
                                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                            }) {
                                for (rid, blob) in rows.flatten() {
                                    if !blob.is_empty() {
                                        avatars_by_record.entry(rid).or_insert(blob);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Load handles from ABMultiValue (property 3 = phone, 4 = email)
    let mut handles_by_record: HashMap<i64, Vec<String>> = HashMap::new();
    if mv_cols.contains("record_id") && mv_cols.contains("property") && mv_cols.contains("value") {
        let mut stmt = conn
            .prepare(
                "SELECT record_id, value FROM ABMultiValue \
                 WHERE property IN (3, 4) AND value IS NOT NULL",
            )
            .map_err(|e| IMessageError::Storage(format!("query ABMultiValue: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| IMessageError::Storage(format!("read ABMultiValue: {e}")))?;
        for (rid, val) in rows.flatten() {
            let norm = normalize_apple_handle(&val);
            if !norm.is_empty() {
                let list = handles_by_record.entry(rid).or_default();
                if !list.iter().any(|existing| existing.eq_ignore_ascii_case(&norm)) {
                    list.push(norm);
                }
            }
        }
    }

    let person_sql = format!(
        "SELECT ROWID, {first}, {last}, {nick}, {org} FROM ABPerson ORDER BY ROWID ASC",
        first = select_col(&person_cols, "First"),
        last = select_col(&person_cols, "Last"),
        nick = select_col(&person_cols, "Nickname"),
        org = select_col(&person_cols, "Organization"),
    );

    let avatars_dir = state_dir.join("avatars");
    let mut avatars_dir_ready = false;

    let mut stmt = conn
        .prepare(&person_sql)
        .map_err(|e| IMessageError::Storage(format!("query ABPerson: {e}")))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })
        .map_err(|e| IMessageError::Storage(format!("read ABPerson: {e}")))?;

    let mut contacts = Vec::new();
    for r in rows.flatten() {
        let (rid, first, last, nick, org) = r;
        let Some(handles) = handles_by_record.remove(&rid) else {
            continue;
        };
        if handles.is_empty() {
            continue;
        }
        let first_s = first.as_deref().map(str::trim).unwrap_or("");
        let last_s = last.as_deref().map(str::trim).unwrap_or("");
        let display_name = match (first_s.is_empty(), last_s.is_empty()) {
            (false, false) => format!("{first_s} {last_s}"),
            (false, true) => first_s.to_string(),
            (true, false) => last_s.to_string(),
            (true, true) => nick
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| org.as_deref().map(str::trim).filter(|s| !s.is_empty()))
                .unwrap_or("")
                .to_string(),
        };
        if display_name.is_empty() {
            continue;
        }

        let avatar_path = if let Some(blob) = avatars_by_record.remove(&rid) {
            if !avatars_dir_ready {
                ensure_dir_0700(&avatars_dir)?;
                avatars_dir_ready = true;
            }
            let ext = sniff_image_ext(&blob);
            let out_path = avatars_dir.join(format!("ab_{rid}.{ext}"));
            write_file_0600(&out_path, &blob)?;
            Some(out_path)
        } else {
            None
        };

        contacts.push(ImportedContact {
            display_name,
            handles,
            avatar_path,
        });
    }

    Ok(contacts)
}

fn sniff_image_ext(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        "jpg"
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "webp"
    } else if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        "heic"
    } else {
        "jpg"
    }
}

// ---------------------------------------------------------------------------
// Secure filesystem helpers (0700 dirs, atomic 0600 writes)
// ---------------------------------------------------------------------------

fn ensure_dir_0700(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| IMessageError::Storage(format!("create dir {}: {e}", dir.display())))?;
        }
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
            .map_err(|e| IMessageError::Storage(format!("create dir {}: {e}", dir.display())))?;
    }
    Ok(())
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let tmp = parent.join(format!(
            ".tmp-import-{}-{}",
            std::process::id(),
            hex::encode(suffix)
        ));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Storage(format!("create tmp {}: {e}", tmp.display())))?;
        if let Err(e) = f.write_all(bytes) {
            let _ = std::fs::remove_file(&tmp);
            return Err(IMessageError::Storage(format!("write tmp: {e}")));
        }
        if let Err(e) = f.sync_all() {
            let _ = std::fs::remove_file(&tmp);
            return Err(IMessageError::Storage(format!("sync tmp: {e}")));
        }
        std::fs::rename(&tmp, path)
            .map_err(|e| IMessageError::Storage(format!("rename to {}: {e}", path.display())))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
            .map_err(|e| IMessageError::Storage(format!("write {}: {e}", path.display())))?;
    }
    Ok(())
}

fn copy_file_0600(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let parent = dst.parent().unwrap_or_else(|| Path::new("."));
        let tmp = parent.join(format!(
            ".tmp-copy-{}-{}",
            std::process::id(),
            hex::encode(suffix)
        ));
        let mut reader = std::fs::File::open(src)
            .map_err(|e| IMessageError::Storage(format!("open {}: {e}", src.display())))?;
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Storage(format!("create tmp {}: {e}", tmp.display())))?;
        if let Err(e) = std::io::copy(&mut reader, &mut writer) {
            let _ = std::fs::remove_file(&tmp);
            return Err(IMessageError::Storage(format!("copy {}: {e}", src.display())));
        }
        if let Err(e) = writer.sync_all() {
            let _ = std::fs::remove_file(&tmp);
            return Err(IMessageError::Storage(format!("sync copy: {e}")));
        }
        std::fs::rename(&tmp, dst)
            .map_err(|e| IMessageError::Storage(format!("rename to {}: {e}", dst.display())))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::copy(src, dst)
            .map_err(|e| IMessageError::Storage(format!("copy {}: {e}", src.display())))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::{block_padding::Pkcs7, BlockEncryptMut};

    type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;

    fn unique_test_dir(label: &str) -> PathBuf {
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let dir = std::env::temp_dir().join(format!(
            "imsg-apple-import-{label}-{}-{}",
            std::process::id(),
            hex::encode(suffix)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_sample_chat_db(db_path: &Path, att_rel: &str, evil_rel: &str) {
        let conn = Connection::open(db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
             CREATE TABLE chat (
                 ROWID INTEGER PRIMARY KEY,
                 guid TEXT,
                 chat_identifier TEXT,
                 display_name TEXT,
                 group_id TEXT,
                 style INTEGER
             );
             CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
             CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
             CREATE TABLE attachment (
                 ROWID INTEGER PRIMARY KEY,
                 guid TEXT,
                 filename TEXT,
                 mime_type TEXT,
                 uti TEXT,
                 transfer_name TEXT,
                 total_bytes INTEGER
             );
             CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER);
             CREATE TABLE message (
                 ROWID INTEGER PRIMARY KEY,
                 guid TEXT,
                 text TEXT,
                 attributedBody BLOB,
                 handle_id INTEGER,
                 date INTEGER,
                 is_from_me INTEGER,
                 subject TEXT,
                 date_delivered INTEGER,
                 date_read INTEGER,
                 date_played INTEGER,
                 date_edited INTEGER,
                 date_retracted INTEGER,
                 is_delivered INTEGER,
                 is_read INTEGER,
                 is_played INTEGER,
                 is_audio_message INTEGER,
                 associated_message_guid TEXT,
                 associated_message_type INTEGER,
                 associated_message_emoji TEXT,
                 thread_originator_guid TEXT,
                 expressive_send_style_id TEXT,
                 balloon_bundle_id TEXT,
                 payload_data BLOB,
                 message_summary_info BLOB,
                 account TEXT
             );",
        )
        .unwrap();

        // Handles: phone + email
        conn.execute("INSERT INTO handle (ROWID, id) VALUES (1, '+1 (415) 555-0100')", [])
            .unwrap();
        conn.execute("INSERT INTO handle (ROWID, id) VALUES (2, 'Alice@Example.COM')", [])
            .unwrap();
        conn.execute("INSERT INTO handle (ROWID, id) VALUES (3, '+14155550199')", [])
            .unwrap();

        // Chats: 1:1 (style 45) + group (style 43)
        conn.execute(
            "INSERT INTO chat (ROWID, guid, chat_identifier, display_name, group_id, style) \
             VALUES (1, 'iMessage;-;+14155550100', '+14155550100', NULL, NULL, 45)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chat (ROWID, guid, chat_identifier, display_name, group_id, style) \
             VALUES (2, 'iMessage;+;chat99999', 'chat99999', 'Weekend Crew', 'GRP-UUID-1', 43)",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO chat_handle_join VALUES (1, 1)", [])
            .unwrap();
        conn.execute("INSERT INTO chat_handle_join VALUES (2, 1)", [])
            .unwrap();
        conn.execute("INSERT INTO chat_handle_join VALUES (2, 2)", [])
            .unwrap();

        // Out-of-order tapback BEFORE its target message (verifies queuing order independence)
        conn.execute(
            "INSERT INTO message (ROWID, guid, text, handle_id, date, is_from_me, \
             associated_message_guid, associated_message_type) \
             VALUES (1, 'tb-early-1', 'Loved \"hi\"', 1, 700000001000000000, 0, 'p:0/msg-1', 2000)",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO chat_message_join VALUES (1, 1)", [])
            .unwrap();

        // Message 1: plain text, incoming, Cocoa nanoseconds timestamp
        conn.execute(
            "INSERT INTO message (ROWID, guid, text, handle_id, date, is_from_me, subject, \
             expressive_send_style_id) \
             VALUES (2, 'msg-1', 'Hello from macOS', 1, 700000000000000000, 0, 'Greetings', \
             'com.apple.messages.effect.CKConfettiEffect')",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO chat_message_join VALUES (1, 2)", [])
            .unwrap();

        // Message 2: NULL text, streamtyped attributedBody with stray U+FFFC, outgoing, Cocoa seconds timestamp,
        // delivered + read + played + audio + inline reply to msg-1
        let attr_blob = crate::nsarchive::encode_streamtyped_attributed_string(
            "\u{fffc}Streamtyped rich body\u{fffc}",
            &[],
        );
        conn.execute(
            "INSERT INTO message (ROWID, guid, text, attributedBody, handle_id, date, is_from_me, \
             date_delivered, date_read, date_played, is_delivered, is_read, is_played, \
             is_audio_message, thread_originator_guid, account) \
             VALUES (3, 'msg-2', NULL, ?1, 1, 700000100, 1, 700000105, 700000110, 700000115, \
             1, 1, 1, 1, 'p:0/msg-1', 'E:Me@Example.com')",
            rusqlite::params![attr_blob],
        )
        .unwrap();
        conn.execute("INSERT INTO chat_message_join VALUES (1, 3)", [])
            .unwrap();

        // Message 3: edited message with message_summary_info bplist `ec` history
        let orig_st = crate::nsarchive::encode_streamtyped_attributed_string("Original typo", &[]);
        let edit_st = crate::nsarchive::encode_streamtyped_attributed_string("Fixed text", &[]);
        let mut e0 = plist::Dictionary::new();
        e0.insert("t".into(), plist::Value::Data(orig_st));
        e0.insert("d".into(), plist::Value::Integer(700_000_200i64.into()));
        let mut e1 = plist::Dictionary::new();
        e1.insert("t".into(), plist::Value::Data(edit_st));
        e1.insert("d".into(), plist::Value::Integer(700_000_250i64.into()));
        let mut ec = plist::Dictionary::new();
        ec.insert(
            "0".into(),
            plist::Value::Array(vec![
                plist::Value::Dictionary(e0),
                plist::Value::Dictionary(e1),
            ]),
        );
        let mut msi = plist::Dictionary::new();
        msi.insert("ec".into(), plist::Value::Dictionary(ec));
        let mut msi_bytes = Vec::new();
        plist::to_writer_binary(&mut msi_bytes, &plist::Value::Dictionary(msi)).unwrap();

        conn.execute(
            "INSERT INTO message (ROWID, guid, text, handle_id, date, is_from_me, \
             date_edited, message_summary_info) \
             VALUES (4, 'msg-3', 'Fixed text', 1, 700000200000000000, 1, 700000250000000000, ?1)",
            rusqlite::params![msi_bytes],
        )
        .unwrap();
        conn.execute("INSERT INTO chat_message_join VALUES (1, 4)", [])
            .unwrap();

        // Message 4: unsent message (date_retracted > 0)
        conn.execute(
            "INSERT INTO message (ROWID, guid, text, handle_id, date, is_from_me, date_retracted) \
             VALUES (5, 'msg-4', 'Should be cleared', 1, 700000300000000000, 1, 700000310000000000)",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO chat_message_join VALUES (1, 5)", [])
            .unwrap();

        // Message 5: group chat message with link preview balloon + valid attachment + traversal attachment
        conn.execute(
            "INSERT INTO message (ROWID, guid, text, handle_id, date, is_from_me, \
             balloon_bundle_id, payload_data) \
             VALUES (6, 'msg-5', 'Check this link', 2, 700000400000000000, 0, \
             'com.apple.messages.URLBalloonProvider', ?1)",
            rusqlite::params![b"bplist00mockpayload".as_slice()],
        )
        .unwrap();
        conn.execute("INSERT INTO chat_message_join VALUES (2, 6)", [])
            .unwrap();

        conn.execute(
            "INSERT INTO attachment (ROWID, guid, filename, mime_type, uti, transfer_name, total_bytes) \
             VALUES (1, 'at_0_ATT-1', ?1, 'image/png', 'public.png', 'pic.png', 12)",
            rusqlite::params![att_rel],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO attachment (ROWID, guid, filename, mime_type, uti, transfer_name, total_bytes) \
             VALUES (2, 'at_1_EVIL', ?1, 'text/plain', 'public.plain-text', '../../evil.txt', 10)",
            rusqlite::params![evil_rel],
        )
        .unwrap();
        conn.execute("INSERT INTO message_attachment_join VALUES (6, 1)", [])
            .unwrap();
        conn.execute("INSERT INTO message_attachment_join VALUES (6, 2)", [])
            .unwrap();

        // More tapbacks on msg-1: emphasize (2004), custom emoji (2006), remove love (3000), bp: prefix
        conn.execute(
            "INSERT INTO message (ROWID, guid, text, handle_id, date, is_from_me, \
             associated_message_guid, associated_message_type) \
             VALUES (7, 'tb-2', 'Emphasized', 2, 700000500000000000, 0, 'bp:msg-1', 2004)",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO chat_message_join VALUES (1, 7)", [])
            .unwrap();

        conn.execute(
            "INSERT INTO message (ROWID, guid, text, handle_id, date, is_from_me, \
             associated_message_guid, associated_message_type, associated_message_emoji) \
             VALUES (8, 'tb-3', 'Reacted 🔥 to \"Hello\"', 2, 700000510000000000, 0, 'p:1/msg-1', 2006, '🔥')",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO chat_message_join VALUES (1, 8)", [])
            .unwrap();

        conn.execute(
            "INSERT INTO message (ROWID, guid, text, handle_id, date, is_from_me, \
             associated_message_guid, associated_message_type) \
             VALUES (9, 'tb-4', 'Removed a heart', 1, 700000520000000000, 0, 'p:0/msg-1', 3000)",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO chat_message_join VALUES (1, 9)", [])
            .unwrap();
    }

    #[test]
    fn imports_macos_chat_db_features_attachments_and_is_idempotent() {
        let root = unique_test_dir("macos");
        let src_dir = root.join("Messages");
        let att_dir = src_dir.join("Attachments").join("ab").join("12");
        std::fs::create_dir_all(&att_dir).unwrap();
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();

        let photo_src = att_dir.join("pic.png");
        std::fs::write(&photo_src, b"\x89PNG\r\n\x1a\nDATA").unwrap();
        // Outside secret file that path-traversal attachment tries to escape to
        let secret_file = root.join("secret.txt");
        std::fs::write(&secret_file, b"top-secret").unwrap();

        let db_path = src_dir.join("chat.db");
        build_sample_chat_db(
            &db_path,
            "~/Library/Messages/Attachments/ab/12/pic.png",
            "~/Library/Messages/Attachments/../../../secret.txt",
        );

        let mut store = LocalStore::open(&state_dir).unwrap();
        let opts = AppleImportOptions {
            self_handle: Some("me@example.com".into()),
            ..Default::default()
        };

        let summary = import_apple_messages(&src_dir, &state_dir, &mut store, &opts).unwrap();
        assert_eq!(summary.source_kind, AppleImportSourceKind::MacOsChatDb);
        assert_eq!(summary.chats_imported, 2);
        assert_eq!(summary.messages_imported, 5);
        assert_eq!(summary.messages_updated, 0);
        assert_eq!(summary.tapbacks_imported, 4);
        assert_eq!(summary.edits_imported, 1);
        assert_eq!(summary.unsends_imported, 1);
        assert_eq!(summary.attachments_copied, 1);

        // Verify 1:1 & group chats
        let dm = store.get_conversation("tel:+14155550100").unwrap();
        assert!(dm.participants.iter().any(|p| p == "tel:+14155550100"));
        let grp = store.get_conversation("GRP-UUID-1").unwrap();
        assert_eq!(grp.display_name.as_deref(), Some("Weekend Crew"));
        assert!(grp.participants.iter().any(|p| p == "mailto:alice@example.com"));

        // Verify msg-1: plain text, subject, effect, Cocoa ns ts, tapbacks
        let m1 = store.get_message("MSG-1").unwrap();
        assert_eq!(m1.text.as_deref(), Some("Hello from macOS"));
        assert_eq!(m1.subject.as_deref(), Some("Greetings"));
        assert_eq!(
            m1.effect_id.as_deref(),
            Some("com.apple.messages.effect.CKConfettiEffect")
        );
        assert_eq!(
            m1.timestamp_ns,
            Some(700_000_000_000_000_000 + APPLE_EPOCH_OFFSET_NS)
        );
        assert_eq!(m1.reactions.len(), 4);
        assert!(m1.reactions.iter().any(|r| r.reaction_label == "love" && !r.removed));
        assert!(m1.reactions.iter().any(|r| r.reaction_label == "love" && r.removed));
        assert!(m1.reactions.iter().any(|r| r.reaction_label == "emphasize" && !r.removed));
        assert!(m1
            .reactions
            .iter()
            .any(|r| r.reaction_label == "emoji:🔥" && r.part_index == 1 && !r.removed));
        // Tapback rows must NOT be stored as standalone messages
        assert!(store.get_message("TB-EARLY-1").is_none());

        // Verify msg-2: attributedBody streamtyped extraction, Cocoa seconds ts, receipts, reply, audio
        let m2 = store.get_message("MSG-2").unwrap();
        assert_eq!(m2.text.as_deref(), Some("Streamtyped rich body"));
        assert!(m2.is_from_me);
        assert_eq!(m2.sender, "mailto:me@example.com");
        assert!(m2.is_audio_message);
        assert_eq!(m2.reply_to_guid.as_deref(), Some("MSG-1"));
        assert_eq!(
            m2.timestamp_ns,
            Some((700_000_100 + APPLE_EPOCH_OFFSET_SECS) * 1_000_000_000)
        );
        assert_eq!(m2.delivered_by, vec!["tel:+14155550100"]);
        assert_eq!(m2.read_by, vec!["tel:+14155550100"]);
        assert_eq!(m2.played_by, vec!["tel:+14155550100"]);

        // Verify msg-3: edit history from message_summary_info `ec`
        let m3 = store.get_message("MSG-3").unwrap();
        assert_eq!(m3.text.as_deref(), Some("Fixed text"));
        assert_eq!(m3.edits.len(), 2);
        assert_eq!(m3.edits[0].text, "Original typo");
        assert_eq!(m3.edits[1].text, "Fixed text");

        // Verify msg-4: unsent
        let m4 = store.get_message("MSG-4").unwrap();
        assert!(m4.unsent);
        assert!(m4.text.is_none());

        // Verify msg-5: group message, balloon, safe attachment copy (0600), traversal blocked
        let m5 = store.get_message("MSG-5").unwrap();
        assert_eq!(m5.chat_id, "GRP-UUID-1");
        assert_eq!(
            m5.balloon_bundle_id.as_deref(),
            Some("com.apple.messages.URLBalloonProvider")
        );
        assert_eq!(
            m5.balloon_payload_b64.as_deref(),
            Some(base64::engine::general_purpose::STANDARD.encode(b"bplist00mockpayload").as_str())
        );
        assert_eq!(m5.attachments.len(), 2);
        let good_att = m5.attachments.iter().find(|a| a.guid == "at_0_ATT-1").unwrap();
        let copied_path = PathBuf::from(good_att.local_path.as_ref().unwrap());
        assert_eq!(copied_path.parent(), Some(state_dir.join("attachments").as_path()));
        assert_eq!(std::fs::read(&copied_path).unwrap(), b"\x89PNG\r\n\x1a\nDATA");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&copied_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let evil_att = m5.attachments.iter().find(|a| a.guid == "at_1_EVIL").unwrap();
        assert!(evil_att.local_path.is_none(), "path traversal attachment must not be copied");

        // Idempotent re-import: 0 new messages, 0 duplicate reactions/edits, 0 redundant copies
        let summary2 = import_apple_messages(&db_path, &state_dir, &mut store, &opts).unwrap();
        assert_eq!(summary2.messages_imported, 0);
        assert_eq!(summary2.messages_updated, 5);
        assert_eq!(summary2.tapbacks_imported, 0);
        assert_eq!(summary2.attachments_copied, 0);
        assert_eq!(store.message_count(), 5);
        assert_eq!(store.get_message("MSG-1").unwrap().reactions.len(), 4);
        assert_eq!(store.get_message("MSG-3").unwrap().edits.len(), 2);
        assert!(store.get_message("MSG-5").unwrap().attachments[0].local_path.is_some());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn imports_older_minimal_schema_without_missing_column_errors() {
        let root = unique_test_dir("old-schema");
        let db_path = root.join("chat.db");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();

        // Older macOS/iOS schema lacking newer columns (date_edited, date_retracted,
        // associated_message_emoji, thread_originator_guid, message_summary_info, etc.)
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
             CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT, chat_identifier TEXT);
             CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
             CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
             CREATE TABLE message (
                 ROWID INTEGER PRIMARY KEY,
                 guid TEXT,
                 text TEXT,
                 handle_id INTEGER,
                 date INTEGER,
                 is_from_me INTEGER
             );
             INSERT INTO handle VALUES (1, '+14155550123');
             INSERT INTO chat VALUES (1, 'iMessage;-;+14155550123', '+14155550123');
             INSERT INTO chat_handle_join VALUES (1, 1);
             INSERT INTO message VALUES (1, 'OLD-1', 'Legacy message', 1, 500000000, 0);
             INSERT INTO chat_message_join VALUES (1, 1);",
        )
        .unwrap();
        drop(conn);

        let mut store = LocalStore::open(&state_dir).unwrap();
        let summary = import_apple_messages(
            &db_path,
            &state_dir,
            &mut store,
            &AppleImportOptions::default(),
        )
        .unwrap();
        assert_eq!(summary.messages_imported, 1);
        assert_eq!(
            store.get_message("OLD-1").unwrap().text.as_deref(),
            Some("Legacy message")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    fn build_addressbook_dbs(ab_path: &Path, img_path: &Path) {
        let ab = Connection::open(ab_path).unwrap();
        ab.execute_batch(
            "CREATE TABLE ABPerson (
                 ROWID INTEGER PRIMARY KEY,
                 First TEXT,
                 Last TEXT,
                 Nickname TEXT,
                 Organization TEXT
             );
             CREATE TABLE ABMultiValue (
                 UID INTEGER PRIMARY KEY,
                 record_id INTEGER,
                 property INTEGER,
                 value TEXT
             );
             INSERT INTO ABPerson VALUES (10, 'Jane', 'Doe', NULL, NULL);
             INSERT INTO ABMultiValue VALUES (1, 10, 3, '+1 (415) 555-0100');
             INSERT INTO ABMultiValue VALUES (2, 10, 4, 'Jane@Example.COM');",
        )
        .unwrap();
        let img = Connection::open(img_path).unwrap();
        img.execute_batch(
            "CREATE TABLE ABFullSizeImage (record_id INTEGER, data BLOB);",
        )
        .unwrap();
        img.execute(
            "INSERT INTO ABFullSizeImage VALUES (10, ?1)",
            rusqlite::params![b"\x89PNG\r\n\x1a\nAVATAR".as_slice()],
        )
        .unwrap();
    }

    #[test]
    fn imports_unencrypted_iphone_backup_sms_attachments_and_addressbook() {
        let root = unique_test_dir("ios-unenc");
        let backup_dir = root.join("backup");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&backup_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        // Manifest.plist (IsEncrypted = false)
        let mut mp = plist::Dictionary::new();
        mp.insert("IsEncrypted".into(), plist::Value::Boolean(false));
        plist::Value::Dictionary(mp)
            .to_file_binary(backup_dir.join("Manifest.plist"))
            .unwrap();

        // Create hashed sms.db
        let sms_hash = SMS_DB_FILE_ID;
        let sms_dir = backup_dir.join(&sms_hash[..2]);
        std::fs::create_dir_all(&sms_dir).unwrap();
        let sms_path = sms_dir.join(sms_hash);
        build_sample_chat_db(
            &sms_path,
            "/var/mobile/Library/SMS/Attachments/ab/12/pic.png",
            "/var/mobile/Library/SMS/Attachments/../../outside.txt",
        );

        // Create hashed MediaDomain attachment
        let att_rel_path = "Library/SMS/Attachments/ab/12/pic.png";
        let att_hash = hex::encode(Sha1::digest(
            format!("MediaDomain-{att_rel_path}").as_bytes(),
        ));
        let att_shard = backup_dir.join(&att_hash[..2]);
        std::fs::create_dir_all(&att_shard).unwrap();
        std::fs::write(att_shard.join(&att_hash), b"\x89PNG\r\n\x1a\nIOSPHOTO").unwrap();

        // Create hashed AddressBook + AddressBookImages
        let ab_hash = ADDRESSBOOK_DB_FILE_ID;
        let ab_shard = backup_dir.join(&ab_hash[..2]);
        std::fs::create_dir_all(&ab_shard).unwrap();
        let img_hash = ADDRESSBOOK_IMAGES_DB_FILE_ID;
        let img_shard = backup_dir.join(&img_hash[..2]);
        std::fs::create_dir_all(&img_shard).unwrap();
        build_addressbook_dbs(&ab_shard.join(ab_hash), &img_shard.join(img_hash));

        // Create Manifest.db
        let manifest = Connection::open(backup_dir.join("Manifest.db")).unwrap();
        manifest
            .execute_batch(
                "CREATE TABLE Files (
                     fileID TEXT PRIMARY KEY,
                     domain TEXT,
                     relativePath TEXT,
                     flags INTEGER,
                     file BLOB
                 );",
            )
            .unwrap();
        manifest
            .execute(
                "INSERT INTO Files VALUES (?1, 'HomeDomain', 'Library/SMS/sms.db', 1, NULL)",
                rusqlite::params![sms_hash],
            )
            .unwrap();
        manifest
            .execute(
                "INSERT INTO Files VALUES (?1, 'MediaDomain', ?2, 1, NULL)",
                rusqlite::params![att_hash, att_rel_path],
            )
            .unwrap();
        manifest
            .execute(
                "INSERT INTO Files VALUES (?1, 'HomeDomain', 'Library/AddressBook/AddressBook.sqlitedb', 1, NULL)",
                rusqlite::params![ab_hash],
            )
            .unwrap();
        manifest
            .execute(
                "INSERT INTO Files VALUES (?1, 'HomeDomain', 'Library/AddressBook/AddressBookImages.sqlitedb', 1, NULL)",
                rusqlite::params![img_hash],
            )
            .unwrap();
        drop(manifest);

        let mut store = LocalStore::open(&state_dir).unwrap();
        let summary = import_apple_messages(
            &backup_dir,
            &state_dir,
            &mut store,
            &AppleImportOptions::default(),
        )
        .unwrap();

        assert_eq!(summary.source_kind, AppleImportSourceKind::IosBackupUnencrypted);
        assert_eq!(summary.messages_imported, 5);
        assert_eq!(summary.attachments_copied, 1);
        assert_eq!(summary.contacts_imported.len(), 1);
        let c = &summary.contacts_imported[0];
        assert_eq!(c.display_name, "Jane Doe");
        assert_eq!(c.handles, vec!["tel:+14155550100", "mailto:jane@example.com"]);
        let avatar_path = c.avatar_path.as_ref().unwrap();
        assert_eq!(avatar_path.parent(), Some(state_dir.join("avatars").as_path()));
        assert_eq!(std::fs::read(avatar_path).unwrap(), b"\x89PNG\r\n\x1a\nAVATAR");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(avatar_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Verify copied iOS attachment content
        let m5 = store.get_message("MSG-5").unwrap();
        let att_local = m5.attachments[0].local_path.as_ref().unwrap();
        assert_eq!(std::fs::read(att_local).unwrap(), b"\x89PNG\r\n\x1a\nIOSPHOTO");

        let _ = std::fs::remove_dir_all(&root);
    }

    fn append_tlv(out: &mut Vec<u8>, tag: &[u8; 4], val: &[u8]) {
        out.extend_from_slice(tag);
        out.extend_from_slice(&(val.len() as u32).to_be_bytes());
        out.extend_from_slice(val);
    }

    fn encrypt_cbc_pkcs7_zero_iv(key: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let iv = [0u8; 16];
        Aes256CbcEnc::new_from_slices(key, &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext)
    }

    fn build_mbfile_bplist(enc_key_blob: &[u8], size: u64) -> Vec<u8> {
        let mut b = crate::nsarchive::NsKeyedArchiveBuilder::new();
        let cls = b.intern_class("MBFile", &["NSObject"]);
        let key_uid = b.add_data(enc_key_blob);
        let root_uid = b.add_object(
            cls,
            vec![
                ("EncryptionKey".into(), crate::messages::BValue::Uid(key_uid)),
                ("ProtectionClass".into(), crate::messages::BValue::UInt(3)),
                ("Size".into(), crate::messages::BValue::UInt(size)),
            ],
        );
        b.finish(root_uid)
    }

    #[test]
    fn encrypted_backup_requires_password_and_decrypts_with_keybag_aes_kw() {
        let root = unique_test_dir("ios-enc");
        let backup_dir = root.join("backup");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&backup_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        let password = "correct-horse-battery";
        let salt = b"0123456789abcdef0123";
        let dpsl = b"fedcba9876543210fedc";
        let dpic: u32 = 100;
        let iter: u32 = 50;

        // Derive passcode key with iOS 10.2+ double PBKDF2
        let mut round1 = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), dpsl, dpic, &mut round1);
        let mut passcode_key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha1>(&round1, salt, iter, &mut passcode_key);

        // Class 3 key wrapped with passcode_key via RFC 3394 AES-256-KW
        let class3_key = [0x33u8; 32];
        let wrapped_class3 = crate::pcs_zone::aes_key_wrap(&passcode_key, &class3_key).unwrap();

        // Build BackupKeyBag TLV
        let mut keybag_tlv = Vec::new();
        append_tlv(&mut keybag_tlv, b"VERS", &3u32.to_be_bytes());
        append_tlv(&mut keybag_tlv, b"TYPE", &2u32.to_be_bytes());
        append_tlv(&mut keybag_tlv, b"UUID", &[0x11; 16]);
        append_tlv(&mut keybag_tlv, b"SALT", salt);
        append_tlv(&mut keybag_tlv, b"ITER", &iter.to_be_bytes());
        append_tlv(&mut keybag_tlv, b"DPSL", dpsl);
        append_tlv(&mut keybag_tlv, b"DPIC", &dpic.to_be_bytes());
        append_tlv(&mut keybag_tlv, b"UUID", &[0x22; 16]);
        append_tlv(&mut keybag_tlv, b"CLAS", &3u32.to_be_bytes());
        append_tlv(&mut keybag_tlv, b"WRAP", &KEYBAG_WRAP_PASSCODE.to_be_bytes());
        append_tlv(&mut keybag_tlv, b"KTYP", &0u32.to_be_bytes());
        append_tlv(&mut keybag_tlv, b"WPKY", &wrapped_class3);

        // Direct unit check on keybag unlock + AES-KW unwrap
        let unlocked = UnlockedBackupKeyBag::unlock(&keybag_tlv, password).unwrap();
        assert_eq!(unlocked.class_keys.get(&3).unwrap().as_slice(), &class3_key);
        assert!(matches!(
            UnlockedBackupKeyBag::unlock(&keybag_tlv, "wrong-password"),
            Err(IMessageError::Auth(_))
        ));

        // Build plaintext sms.db + attachment, then encrypt each with its own file key
        let plain_sms_path = root.join("plain-sms.db");
        build_sample_chat_db(
            &plain_sms_path,
            "/var/mobile/Library/SMS/Attachments/ab/12/pic.png",
            "/var/mobile/Library/SMS/Attachments/../../nope.txt",
        );
        let plain_sms = std::fs::read(&plain_sms_path).unwrap();
        let sms_file_key = [0x44u8; 32];
        let mut sms_enc_key_blob = 3u32.to_le_bytes().to_vec();
        sms_enc_key_blob.extend_from_slice(
            &crate::pcs_zone::aes_key_wrap(&class3_key, &sms_file_key).unwrap(),
        );
        let enc_sms = encrypt_cbc_pkcs7_zero_iv(&sms_file_key, &plain_sms);
        let sms_shard = backup_dir.join(&SMS_DB_FILE_ID[..2]);
        std::fs::create_dir_all(&sms_shard).unwrap();
        std::fs::write(sms_shard.join(SMS_DB_FILE_ID), &enc_sms).unwrap();

        let att_rel_path = "Library/SMS/Attachments/ab/12/pic.png";
        let att_hash = hex::encode(Sha1::digest(
            format!("MediaDomain-{att_rel_path}").as_bytes(),
        ));
        let plain_att = b"\x89PNG\r\n\x1a\nENCRYPTED_ATT";
        let att_file_key = [0x55u8; 32];
        let mut att_enc_key_blob = 3u32.to_le_bytes().to_vec();
        att_enc_key_blob.extend_from_slice(
            &crate::pcs_zone::aes_key_wrap(&class3_key, &att_file_key).unwrap(),
        );
        let enc_att = encrypt_cbc_pkcs7_zero_iv(&att_file_key, plain_att);
        let att_shard = backup_dir.join(&att_hash[..2]);
        std::fs::create_dir_all(&att_shard).unwrap();
        std::fs::write(att_shard.join(&att_hash), &enc_att).unwrap();

        // Build plaintext Manifest.db with MBFile NSKeyedArchiver blobs, then encrypt it
        let plain_manifest_path = root.join("plain-manifest.db");
        let manifest = Connection::open(&plain_manifest_path).unwrap();
        manifest
            .execute_batch(
                "CREATE TABLE Files (
                     fileID TEXT PRIMARY KEY,
                     domain TEXT,
                     relativePath TEXT,
                     flags INTEGER,
                     file BLOB
                 );",
            )
            .unwrap();
        manifest
            .execute(
                "INSERT INTO Files VALUES (?1, 'HomeDomain', 'Library/SMS/sms.db', 1, ?2)",
                rusqlite::params![
                    SMS_DB_FILE_ID,
                    build_mbfile_bplist(&sms_enc_key_blob, plain_sms.len() as u64)
                ],
            )
            .unwrap();
        manifest
            .execute(
                "INSERT INTO Files VALUES (?1, 'MediaDomain', ?2, 1, ?3)",
                rusqlite::params![
                    att_hash,
                    att_rel_path,
                    build_mbfile_bplist(&att_enc_key_blob, plain_att.len() as u64)
                ],
            )
            .unwrap();
        drop(manifest);

        let plain_manifest = std::fs::read(&plain_manifest_path).unwrap();
        let manifest_file_key = [0x66u8; 32];
        let mut manifest_key_blob = 3u32.to_le_bytes().to_vec();
        manifest_key_blob.extend_from_slice(
            &crate::pcs_zone::aes_key_wrap(&class3_key, &manifest_file_key).unwrap(),
        );
        let enc_manifest = encrypt_cbc_pkcs7_zero_iv(&manifest_file_key, &plain_manifest);
        std::fs::write(backup_dir.join("Manifest.db"), &enc_manifest).unwrap();

        // Write Manifest.plist
        let mut mp = plist::Dictionary::new();
        mp.insert("IsEncrypted".into(), plist::Value::Boolean(true));
        mp.insert("BackupKeyBag".into(), plist::Value::Data(keybag_tlv));
        mp.insert("ManifestKey".into(), plist::Value::Data(manifest_key_blob));
        plist::Value::Dictionary(mp)
            .to_file_binary(backup_dir.join("Manifest.plist"))
            .unwrap();

        // 1. Missing password -> clean Auth error
        let mut store = LocalStore::open(&state_dir).unwrap();
        let err = import_apple_messages(
            &backup_dir,
            &state_dir,
            &mut store,
            &AppleImportOptions::default(),
        )
        .unwrap_err();
        match err {
            IMessageError::Auth(msg) => {
                assert!(msg.contains("Encrypted iPhone backup requires backup password"));
            }
            other => panic!("expected Auth error, got {other:?}"),
        }

        // 2. Wrong password -> clean Auth error
        let wrong = import_apple_messages(
            &backup_dir,
            &state_dir,
            &mut store,
            &AppleImportOptions {
                backup_password: Some("wrong-pass".into()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(wrong, IMessageError::Auth(_)));

        // 3. Correct password -> full decrypt + import
        let summary = import_apple_messages(
            &backup_dir,
            &state_dir,
            &mut store,
            &AppleImportOptions {
                backup_password: Some(password.into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(summary.source_kind, AppleImportSourceKind::IosBackupEncrypted);
        assert_eq!(summary.messages_imported, 5);
        assert_eq!(summary.attachments_copied, 1);
        let m5 = store.get_message("MSG-5").unwrap();
        let att_local = m5.attachments[0].local_path.as_ref().unwrap();
        assert_eq!(std::fs::read(att_local).unwrap(), plain_att);

        // 4. Verify RAII temp dir was cleaned up inside state_dir
        let leftover_tmps: Vec<_> = std::fs::read_dir(&state_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".apple-import-"))
            .collect();
        assert!(leftover_tmps.is_empty(), "temp decrypted workspace must be cleaned up on drop");

        let _ = std::fs::remove_dir_all(&root);
    }
}

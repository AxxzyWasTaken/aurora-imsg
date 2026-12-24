//! Persistent auto-renewing storage for Apple Silicon hardware SEP BAA key handles and
//! Humbug-minted certificate chains (`/var/lib/aurora-baa-signer/{ids,apns}.json`).

use crate::aurora_baa::humbug::{
    extract_x509_p256_pubkey, mint_baa_cert, BaaProfile, MintedCertChain,
};
use crate::aurora_baa::hw::{discover_hardware, DeviceHardwareInfo};
use crate::aurora_baa::sep::{SepKeyBackend, PUB_LEN};
use crate::error::{IMessageError, Result};
use crate::ids::BaaCertChain;
use base64::Engine as _;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_STATE_DIR: &str = "/var/lib/aurora-baa-signer";

type MintFn = Box<
    dyn Fn(&dyn SepKeyBackend, &DeviceHardwareInfo, &[u8], &[u8; PUB_LEN], BaaProfile) -> Result<MintedCertChain>
        + Send
        + Sync,
>;
type DiscoverFn = Box<dyn Fn(&dyn SepKeyBackend) -> Result<DeviceHardwareInfo> + Send + Sync>;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedProfile {
    version: u32,
    profile: BaaProfile,
    handle_b64: String,
    rk_pub_b64: String,
    leaf_der_b64: String,
    intermediate_der_b64: String,
    not_before: u64,
    not_after: u64,
    minted_at: u64,
}

#[derive(Clone, Debug)]
struct CachedProfile {
    handle: Vec<u8>,
    leaf_der: Vec<u8>,
    intermediate_der: Vec<u8>,
    not_after: u64,
}

/// Public hardware & readiness summary (strictly excludes serial number and ECID).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreStatus {
    pub model: String,
    pub chip_id: u32,
    pub board_id: u32,
    pub aon_security: u32,
    pub ids_ready: bool,
    pub apns_ready: bool,
}

struct BaaStoreInner {
    hw: Option<DeviceHardwareInfo>,
    profiles: HashMap<BaaProfile, CachedProfile>,
}

/// Thread-safe persistent SEP BAA certificate & key-handle manager.
pub struct BaaStore {
    state_dir: PathBuf,
    sep: Box<dyn SepKeyBackend>,
    mint_fn: MintFn,
    discover_fn: DiscoverFn,
    inner: Mutex<BaaStoreInner>,
}

impl BaaStore {
    /// Create a production store backed by `sep` and `state_dir`.
    pub fn new(state_dir: PathBuf, sep: Box<dyn SepKeyBackend>) -> Self {
        Self {
            state_dir,
            sep,
            mint_fn: Box::new(mint_baa_cert),
            discover_fn: Box::new(discover_hardware),
            inner: Mutex::new(BaaStoreInner {
                hw: None,
                profiles: HashMap::new(),
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_hooks(
        state_dir: PathBuf,
        sep: Box<dyn SepKeyBackend>,
        discover_fn: DiscoverFn,
        mint_fn: MintFn,
    ) -> Self {
        Self {
            state_dir,
            sep,
            mint_fn,
            discover_fn,
            inner: Mutex::new(BaaStoreInner {
                hw: None,
                profiles: HashMap::new(),
            }),
        }
    }

    fn profile_path(&self, profile: BaaProfile) -> PathBuf {
        self.state_dir.join(format!("{}.json", profile.as_str()))
    }

    /// Return `(BaaCertChain, not_after_unix)` for `profile`, auto-minting on
    /// first use and auto-renewing inside the profile's renewal window.
    pub fn certs(&self, profile: BaaProfile) -> Result<(BaaCertChain, u64)> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| IMessageError::Storage("BaaStore mutex poisoned".into()))?;
        let entry = self.ensure_profile_locked(&mut guard, profile, now_unix_secs())?;
        Ok((
            BaaCertChain {
                leaf_der: entry.leaf_der,
                intermediate_der: entry.intermediate_der,
            },
            entry.not_after,
        ))
    }

    /// Sign raw `payload` bytes (`SHA-256(payload)` -> `/dev/sep-key IOC_SIGN`)
    /// using the SEP ref-key backing `profile`, returning ASN.1 DER `(r, s)`.
    pub fn sign(&self, profile: BaaProfile, payload: &[u8]) -> Result<Vec<u8>> {
        let handle = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| IMessageError::Storage("BaaStore mutex poisoned".into()))?;
            let entry = self.ensure_profile_locked(&mut guard, profile, now_unix_secs())?;
            entry.handle
        };
        let digest: [u8; 32] = Sha256::digest(payload).into();
        self.sep.sign(&handle, &digest)
    }

    /// Return non-identifying hardware metadata and current profile readiness
    /// without triggering network minting.
    pub fn status(&self) -> Result<StoreStatus> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| IMessageError::Storage("BaaStore mutex poisoned".into()))?;
        let hw = self.ensure_hw_locked(&mut guard)?.clone();
        let now = now_unix_secs();
        let ids_ready = self.is_profile_ready_locked(&mut guard, BaaProfile::Ids, now);
        let apns_ready = self.is_profile_ready_locked(&mut guard, BaaProfile::Apns, now);
        Ok(StoreStatus {
            model: hw.model,
            chip_id: hw.chip_id,
            board_id: hw.board_id,
            aon_security: hw.aon_security,
            ids_ready,
            apns_ready,
        })
    }

    fn ensure_hw_locked<'a>(
        &self,
        guard: &'a mut BaaStoreInner,
    ) -> Result<&'a DeviceHardwareInfo> {
        if guard.hw.is_none() {
            let hw = (self.discover_fn)(self.sep.as_ref())?;
            guard.hw = Some(hw);
        }
        Ok(guard.hw.as_ref().expect("hw populated"))
    }

    fn is_profile_ready_locked(
        &self,
        guard: &mut BaaStoreInner,
        profile: BaaProfile,
        now: u64,
    ) -> bool {
        if let Some(cached) = guard.profiles.get(&profile) {
            return !needs_renewal(cached.not_after, profile, now);
        }
        if let Ok(Some(loaded)) = self.load_profile_from_disk(profile) {
            let ready = !needs_renewal(loaded.not_after, profile, now);
            guard.profiles.insert(profile, loaded);
            return ready;
        }
        false
    }

    fn ensure_profile_locked(
        &self,
        guard: &mut BaaStoreInner,
        profile: BaaProfile,
        now: u64,
    ) -> Result<CachedProfile> {
        if let Some(cached) = guard.profiles.get(&profile) {
            if !needs_renewal(cached.not_after, profile, now) {
                return Ok(cached.clone());
            }
        } else if let Ok(Some(loaded)) = self.load_profile_from_disk(profile) {
            if !needs_renewal(loaded.not_after, profile, now) {
                guard.profiles.insert(profile, loaded.clone());
                return Ok(loaded);
            }
        }

        // Mint fresh SEP ref-key + BAA chain.
        let hw = self.ensure_hw_locked(guard)?.clone();
        let (handle, rk_pub) = self.sep.create()?;
        let minted = (self.mint_fn)(self.sep.as_ref(), &hw, &handle, &rk_pub, profile)?;

        let cached = CachedProfile {
            handle: handle.clone(),
            leaf_der: minted.leaf_der.clone(),
            intermediate_der: minted.intermediate_der.clone(),
            not_after: minted.not_after,
        };
        self.save_profile_to_disk(profile, &handle, &rk_pub, &minted, now)?;
        guard.profiles.insert(profile, cached.clone());
        Ok(cached)
    }

    fn load_profile_from_disk(&self, profile: BaaProfile) -> Result<Option<CachedProfile>> {
        let path = self.profile_path(profile);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(IMessageError::Storage(format!(
                    "stat {}: {e}",
                    path.display()
                )))
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(IMessageError::Storage(format!(
                "refusing non-regular file {}",
                path.display()
            )));
        }
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| IMessageError::Storage(format!("read {}: {e}", path.display())))?;
        let persisted: PersistedProfile = serde_json::from_str(&raw)
            .map_err(|e| IMessageError::Storage(format!("parse {}: {e}", path.display())))?;
        if persisted.profile != profile {
            return Ok(None);
        }

        let b64 = base64::engine::general_purpose::STANDARD;
        let handle = b64
            .decode(persisted.handle_b64.trim())
            .map_err(|e| IMessageError::Storage(format!("decode handle_b64: {e}")))?;
        let rk_pub_vec = b64
            .decode(persisted.rk_pub_b64.trim())
            .map_err(|e| IMessageError::Storage(format!("decode rk_pub_b64: {e}")))?;
        if rk_pub_vec.len() != PUB_LEN {
            return Ok(None);
        }
        let mut rk_pub = [0u8; PUB_LEN];
        rk_pub.copy_from_slice(&rk_pub_vec);

        let leaf_der = b64
            .decode(persisted.leaf_der_b64.trim())
            .map_err(|e| IMessageError::Storage(format!("decode leaf_der_b64: {e}")))?;
        let intermediate_der = b64
            .decode(persisted.intermediate_der_b64.trim())
            .map_err(|e| IMessageError::Storage(format!("decode intermediate_der_b64: {e}")))?;

        // Verify the handle still resolves in this SEP and matches the stored cert.
        match self.sep.public_key(&handle) {
            Ok(live_pub) if live_pub == rk_pub => {}
            _ => return Ok(None),
        }
        if extract_x509_p256_pubkey(&leaf_der).ok() != Some(rk_pub) {
            return Ok(None);
        }

        Ok(Some(CachedProfile {
            handle,
            leaf_der,
            intermediate_der,
            not_after: persisted.not_after,
        }))
    }

    fn save_profile_to_disk(
        &self,
        profile: BaaProfile,
        handle: &[u8],
        rk_pub: &[u8; PUB_LEN],
        minted: &MintedCertChain,
        now: u64,
    ) -> Result<()> {
        ensure_secure_dir_0700(&self.state_dir)?;
        let path = self.profile_path(profile);
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err(IMessageError::Storage(format!(
                    "refusing to overwrite symlink {}",
                    path.display()
                )));
            }
        }

        let b64 = base64::engine::general_purpose::STANDARD;
        let persisted = PersistedProfile {
            version: 1,
            profile,
            handle_b64: b64.encode(handle),
            rk_pub_b64: b64.encode(rk_pub),
            leaf_der_b64: b64.encode(&minted.leaf_der),
            intermediate_der_b64: b64.encode(&minted.intermediate_der),
            not_before: minted.not_before,
            not_after: minted.not_after,
            minted_at: now,
        };
        let body = serde_json::to_string_pretty(&persisted)
            .map_err(|e| IMessageError::Storage(format!("encode BAA state JSON: {e}")))?;
        write_atomic_0600(&path, body.as_bytes())
    }
}

fn needs_renewal(not_after: u64, profile: BaaProfile, now: u64) -> bool {
    now.saturating_add(profile.renew_before_secs()) >= not_after
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ensure_secure_dir_0700(dir: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(IMessageError::Storage(format!(
                "BAA state dir {} is not a real directory",
                dir.display()
            )));
        }
    } else {
        std::fs::create_dir_all(dir).map_err(|e| {
            IMessageError::Storage(format!("create BAA state dir {}: {e}", dir.display()))
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            IMessageError::Storage(format!("chmod 0700 {}: {e}", dir.display()))
        })?;
    }
    Ok(())
}

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut suffix = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let tmp = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        hex::encode(suffix)
    ));
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Storage(format!("open tmp {}: {e}", tmp.display())))?;
        f.write_all(bytes)
            .map_err(|e| IMessageError::Storage(format!("write tmp: {e}")))?;
        f.sync_all()
            .map_err(|e| IMessageError::Storage(format!("sync tmp: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, bytes)
            .map_err(|e| IMessageError::Storage(format!("write tmp: {e}")))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        IMessageError::Storage(format!("rename {} -> {}: {e}", tmp.display(), path.display()))
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::aurora_baa::sep::{SepKeyInfo, DIGEST_LEN};
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Pure-software mock SEP backend backed by `ring` P-256 keys (zero hardware needed).
    pub struct MockSepBackend {
        keys: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
        next_id: AtomicUsize,
    }

    impl MockSepBackend {
        pub fn new() -> Self {
            Self {
                keys: Mutex::new(HashMap::new()),
                next_id: AtomicUsize::new(1),
            }
        }
    }

    impl SepKeyBackend for MockSepBackend {
        fn info(&self) -> Result<SepKeyInfo> {
            Ok(SepKeyInfo {
                version: 4,
                flags_supported: 0,
                handle_max: 2048,
                features: 0xc3,
            })
        }

        fn create(&self) -> Result<(Vec<u8>, [u8; PUB_LEN])> {
            let rng = SystemRandom::new();
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                .map_err(|_| IMessageError::Crypto("mock keygen".into()))?;
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), &rng)
                .map_err(|_| IMessageError::Crypto("mock parse".into()))?;
            let mut pub_bytes = [0u8; PUB_LEN];
            pub_bytes.copy_from_slice(kp.public_key().as_ref());
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let handle = format!("MOCK-HANDLE-{id:04}").into_bytes();
            self.keys
                .lock()
                .unwrap()
                .insert(handle.clone(), doc.as_ref().to_vec());
            Ok((handle, pub_bytes))
        }

        fn sign(&self, handle: &[u8], digest: &[u8; DIGEST_LEN]) -> Result<Vec<u8>> {
            // Note: ring's ECDSA_P256_SHA256_ASN1_SIGNING hashes its input internally.
            // For mock tests that verify signatures against the raw payload, use `MockSepRawBackend`
            // or sign the digest directly. Here we sign `digest` so `SepKeyBackend::sign` returns a
            // valid ASN.1 DER ECDSA signature.
            let pkcs8 = self
                .keys
                .lock()
                .unwrap()
                .get(handle)
                .cloned()
                .ok_or_else(|| IMessageError::Crypto("unknown mock handle".into()))?;
            let rng = SystemRandom::new();
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &rng)
                .map_err(|_| IMessageError::Crypto("mock key".into()))?;
            let sig = kp
                .sign(&rng, digest)
                .map_err(|_| IMessageError::Crypto("mock sign".into()))?;
            Ok(sig.as_ref().to_vec())
        }

        fn public_key(&self, handle: &[u8]) -> Result<[u8; PUB_LEN]> {
            let pkcs8 = self
                .keys
                .lock()
                .unwrap()
                .get(handle)
                .cloned()
                .ok_or_else(|| IMessageError::Crypto("unknown mock handle".into()))?;
            let rng = SystemRandom::new();
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &rng)
                .map_err(|_| IMessageError::Crypto("mock key".into()))?;
            let mut pub_bytes = [0u8; PUB_LEN];
            pub_bytes.copy_from_slice(kp.public_key().as_ref());
            Ok(pub_bytes)
        }

        fn attest(
            &self,
            _skt: u32,
            _skg: u32,
            _handle: &[u8],
            _salt: &[u8],
            _data: &[u8],
        ) -> Result<Vec<u8>> {
            Ok(vec![0x30, 0x00])
        }

        fn syskey_pub(&self, skt: u32, _skg: u32) -> Result<Vec<u8>> {
            let len = if skt == 1 { 97 } else { 65 };
            let mut out = vec![0x04];
            out.resize(len, 0x11);
            Ok(out)
        }
    }

    pub fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 0x80 {
            out.push(val.len() as u8);
        } else {
            out.push(0x81);
            out.push(val.len() as u8);
        }
        out.extend_from_slice(val);
        out
    }

    pub fn build_mock_p256_cert(pubkey: &[u8; 65]) -> Vec<u8> {
        let alg = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
            ]
            .concat(),
        );
        let mut bitstr = Vec::with_capacity(66);
        bitstr.push(0x00);
        bitstr.extend_from_slice(pubkey);
        let spki = der_tlv(0x30, &[alg, der_tlv(0x03, &bitstr)].concat());
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"260101000000Z"),
                der_tlv(0x17, b"290101000000Z"),
            ]
            .concat(),
        );
        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xa0, &der_tlv(0x02, &[0x02])),
                der_tlv(0x02, &[0x01]),
                der_tlv(
                    0x30,
                    &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
                ),
                der_tlv(0x30, &[]),
                validity,
                der_tlv(0x30, &[]),
                spki,
            ]
            .concat(),
        );
        der_tlv(0x30, &tbs)
    }

    pub fn make_mock_store(dir: PathBuf, mint_count: Arc<AtomicUsize>, not_after_offset: u64) -> BaaStore {
        let discover: DiscoverFn = Box::new(|_| {
            Ok(DeviceHardwareInfo {
                chip_id: 0x8103,
                ecid: 0x0011_2233_4455_6677,
                board_id: 0x24,
                aon_security: 0x0800_002F,
                serial_number: "TESTSERIAL99".into(),
                model: "Synthetic Apple Silicon".into(),
                compatible: vec!["apple,synthetic".into()],
            })
        });
        let mint: MintFn = Box::new(move |_sep, _hw, _handle, rk_pub, _profile| {
            mint_count.fetch_add(1, Ordering::SeqCst);
            let now = now_unix_secs();
            let leaf = build_mock_p256_cert(rk_pub);
            let mut interm_pub = [0x22u8; 65];
            interm_pub[0] = 0x04;
            let interm = build_mock_p256_cert(&interm_pub);
            Ok(MintedCertChain {
                leaf_der: leaf,
                intermediate_der: interm,
                not_before: now.saturating_sub(60),
                not_after: now + not_after_offset,
            })
        });
        BaaStore::with_hooks(dir, Box::new(MockSepBackend::new()), discover, mint)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn store_mints_caches_persists_0600_and_auto_renews() {
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let dir = std::env::temp_dir().join(format!("aurora-baa-store-{}", hex::encode(suffix)));

        let mints = Arc::new(AtomicUsize::new(0));
        let store = make_mock_store(dir.clone(), Arc::clone(&mints), 90 * 86_400);

        let st0 = store.status().unwrap();
        assert!(!st0.ids_ready);
        assert!(!st0.apns_ready);
        assert_eq!(st0.chip_id, 0x8103);

        // First call mints IDS
        let (chain1, na1) = store.certs(BaaProfile::Ids).unwrap();
        assert_eq!(mints.load(Ordering::SeqCst), 1);
        assert!(na1 > now_unix_secs());

        // Second call uses cache (no remint)
        let (chain2, _) = store.certs(BaaProfile::Ids).unwrap();
        assert_eq!(mints.load(Ordering::SeqCst), 1);
        assert_eq!(chain1, chain2);

        // Sign works
        let sig = store.sign(BaaProfile::Ids, b"hello-baa").unwrap();
        assert!(!sig.is_empty());

        let st1 = store.status().unwrap();
        assert!(st1.ids_ready);
        assert!(!st1.apns_ready);

        // Verify permissions 0700 dir + 0600 file
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dmode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let fmode = std::fs::metadata(dir.join("ids.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dmode, 0o700);
            assert_eq!(fmode, 0o600);
        }

        // Near-expiry (< 14 days for IDS) triggers renewal
        let mints2 = Arc::new(AtomicUsize::new(0));
        let expiring = make_mock_store(
            dir.join("exp"),
            Arc::clone(&mints2),
            5 * 86_400, // < 14 days
        );
        let _ = expiring.certs(BaaProfile::Ids).unwrap();
        assert_eq!(mints2.load(Ordering::SeqCst), 1);
        let _ = expiring.certs(BaaProfile::Ids).unwrap();
        assert_eq!(mints2.load(Ordering::SeqCst), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

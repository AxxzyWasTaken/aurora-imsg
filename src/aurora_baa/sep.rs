//! Safe userspace wrapper for the Apple Silicon Linux `/dev/sep-key` ioctl ABI.
//!
//! Matches `drivers/soc/apple/key.rs` (magic `0xB1`, interface version 4):
//! - `IOC_INFO` (`0x20`, 16 B)
//! - `IOC_CREATE` (`0x21`, 2124 B)
//! - `IOC_SIGN` (`0x22`, 2164 B)
//! - `IOC_PUBLIC` (`0x23`, 2124 B)
//! - `IOC_ATTEST` (`0x2b`, 6752 B)
//! - `IOC_SYSKEY_PUB` (`0x2c`, 152 B)

use crate::error::{IMessageError, Result};
use std::mem::size_of;

pub const DEVICE_PATH: &str = "/dev/sep-key";

pub const MAGIC: u32 = 0xB1;

pub const HANDLE_MAX: usize = 2048;
pub const PUB_LEN: usize = 65;
pub const DIGEST_LEN: usize = 32;
pub const SIG_MAX: usize = 72;
pub const ATTEST_SALT_MAX: usize = 64;
pub const ATTEST_DATA_MAX: usize = 512;
pub const ATTEST_MAX: usize = 4096;
pub const SYSKEY_PUB_MAX: usize = 128;

pub const FEATURE_CANCEL: u32 = 0x01;
pub const FEATURE_SEAL: u32 = 0x02;
pub const FEATURE_PASSWORD: u32 = 0x04;
pub const FEATURE_CONTEXTS: u32 = 0x20;
pub const FEATURE_ATTEST: u32 = 0x40;
pub const FEATURE_SYSKEY_INFO: u32 = 0x80;

/// System key types (`skt` wire values).
pub const SYSKEY_SIK: u32 = 1;
pub const SYSKEY_UIK: u32 = 2;
pub const SYSKEY_OIK: u32 = 6;
pub const SYSKEY_DAK: u32 = 9;
pub const SYSKEY_SDAK: u32 = 10;

/// System key generations (`skg` wire values).
pub const SYSKEY_GEN_FACTORY: u32 = 1;
pub const ATTEST_GEN_COMMITTED: u32 = 2;

const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;
const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u32, nr: u32, size: usize) -> u32 {
    (dir << IOC_DIRSHIFT)
        | ((size as u32) << IOC_SIZESHIFT)
        | (ty << IOC_TYPESHIFT)
        | (nr << IOC_NRSHIFT)
}

const fn ior<T>(ty: u32, nr: u32) -> u32 {
    ioc(IOC_READ, ty, nr, size_of::<T>())
}

const fn iowr<T>(ty: u32, nr: u32) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, size_of::<T>())
}

/// `IOC_INFO` payload (`_IOR(0xB1, 0x20, SepKeyInfo)`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SepKeyInfo {
    pub version: u32,
    pub flags_supported: u32,
    pub handle_max: u32,
    pub features: u32,
}

/// `IOC_CREATE` payload (`_IOWR(0xB1, 0x21, SepKeyCreate)`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SepKeyCreate {
    pub flags: u32,
    pub handle_len: u32,
    pub public_key: [u8; PUB_LEN],
    pub reserved: [u8; 3],
    pub handle: [u8; HANDLE_MAX],
}

/// `IOC_SIGN` payload (`_IOWR(0xB1, 0x22, SepKeySign)`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SepKeySign {
    pub flags: u32,
    pub handle_len: u32,
    pub digest: [u8; DIGEST_LEN],
    pub sig_len: u32,
    pub signature: [u8; SIG_MAX],
    pub handle: [u8; HANDLE_MAX],
}

/// `IOC_PUBLIC` payload (`_IOWR(0xB1, 0x23, SepKeyPublic)`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SepKeyPublic {
    pub flags: u32,
    pub handle_len: u32,
    pub public_key: [u8; PUB_LEN],
    pub reserved: [u8; 3],
    pub handle: [u8; HANDLE_MAX],
}

/// `IOC_ATTEST` payload (`_IOWR(0xB1, 0x2b, SepKeyAttest)`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SepKeyAttest {
    pub flags: u32,
    pub system_key_type: u32,
    pub system_key_gen: u32,
    pub handle_len: u32,
    pub salt_len: u32,
    pub data_len: u32,
    pub attestation_len: u32,
    pub reserved: u32,
    pub handle: [u8; HANDLE_MAX],
    pub salt: [u8; ATTEST_SALT_MAX],
    pub data: [u8; ATTEST_DATA_MAX],
    pub attestation: [u8; ATTEST_MAX],
}

/// `IOC_SYSKEY_PUB` payload (`_IOWR(0xB1, 0x2c, SepKeySyskeyPub)`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SepKeySyskeyPub {
    pub flags: u32,
    pub system_key_type: u32,
    pub system_key_gen: u32,
    pub pub_len: u32,
    pub reserved: [u32; 2],
    pub public_key: [u8; SYSKEY_PUB_MAX],
}

// Compile-time ABI size assertions matching `drivers/soc/apple/key.rs`.
const _: () = {
    assert!(size_of::<SepKeyInfo>() == 16);
    assert!(size_of::<SepKeyCreate>() == 2124);
    assert!(size_of::<SepKeySign>() == 2164);
    assert!(size_of::<SepKeyPublic>() == 2124);
    assert!(size_of::<SepKeyAttest>() == 6752);
    assert!(size_of::<SepKeySyskeyPub>() == 152);
};

pub const IOC_INFO: u32 = ior::<SepKeyInfo>(MAGIC, 0x20);
pub const IOC_CREATE: u32 = iowr::<SepKeyCreate>(MAGIC, 0x21);
pub const IOC_SIGN: u32 = iowr::<SepKeySign>(MAGIC, 0x22);
pub const IOC_PUBLIC: u32 = iowr::<SepKeyPublic>(MAGIC, 0x23);
pub const IOC_ATTEST: u32 = iowr::<SepKeyAttest>(MAGIC, 0x2b);
pub const IOC_SYSKEY_PUB: u32 = iowr::<SepKeySyskeyPub>(MAGIC, 0x2c);

/// Abstract SEP key backend so hardware discovery, Humbug minting, and storage
/// logic can be unit-tested cleanly without a live `/dev/sep-key`.
pub trait SepKeyBackend: Send + Sync {
    fn info(&self) -> Result<SepKeyInfo>;
    fn create(&self) -> Result<(Vec<u8>, [u8; PUB_LEN])>;
    fn sign(&self, handle: &[u8], digest: &[u8; DIGEST_LEN]) -> Result<Vec<u8>>;
    fn public_key(&self, handle: &[u8]) -> Result<[u8; PUB_LEN]>;
    fn attest(
        &self,
        skt: u32,
        skg: u32,
        handle: &[u8],
        salt: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>>;
    fn syskey_pub(&self, skt: u32, skg: u32) -> Result<Vec<u8>>;
}

/// Safe Linux `/dev/sep-key` handle.
#[cfg(target_os = "linux")]
pub struct SepKeyDevice {
    file: std::fs::File,
}

#[cfg(target_os = "linux")]
impl SepKeyDevice {
    /// Open `/dev/sep-key` for read/write ioctls.
    pub fn open() -> Result<Self> {
        Self::open_path(std::path::Path::new(DEVICE_PATH))
    }

    /// Open a specific SEP key device path.
    pub fn open_path(path: &std::path::Path) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| {
                IMessageError::Crypto(format!("open {} failed: {e}", path.display()))
            })?;
        Ok(Self { file })
    }

    fn ioctl_raw<T>(&self, req: u32, arg: &mut T, name: &str) -> Result<()> {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: `arg` is a valid mutable pointer to the exact `#[repr(C)]` struct
        // matching the kernel ABI for `req`, and the file descriptor is owned by `self`.
        let rc = unsafe {
            libc::ioctl(
                self.file.as_raw_fd(),
                req as libc::Ioctl,
                arg as *mut T,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(IMessageError::Crypto(format!(
                "/dev/sep-key {name} ioctl failed: {err}"
            )));
        }
        Ok(())
    }

    pub fn info(&self) -> Result<SepKeyInfo> {
        let mut req = SepKeyInfo::default();
        self.ioctl_raw(IOC_INFO, &mut req, "INFO")?;
        Ok(req)
    }

    pub fn create(&self) -> Result<(Vec<u8>, [u8; PUB_LEN])> {
        let mut req = Box::new(SepKeyCreate {
            flags: 0,
            handle_len: 0,
            public_key: [0u8; PUB_LEN],
            reserved: [0u8; 3],
            handle: [0u8; HANDLE_MAX],
        });
        self.ioctl_raw(IOC_CREATE, &mut *req, "CREATE")?;
        let hlen = req.handle_len as usize;
        if hlen == 0 || hlen > HANDLE_MAX {
            return Err(IMessageError::Crypto(format!(
                "/dev/sep-key CREATE returned invalid handle_len {hlen}"
            )));
        }
        if req.public_key[0] != 0x04 {
            return Err(IMessageError::Crypto(
                "/dev/sep-key CREATE returned non-uncompressed P-256 public key".into(),
            ));
        }
        Ok((req.handle[..hlen].to_vec(), req.public_key))
    }

    pub fn sign(&self, handle: &[u8], digest: &[u8; DIGEST_LEN]) -> Result<Vec<u8>> {
        if handle.is_empty() || handle.len() > HANDLE_MAX {
            return Err(IMessageError::Crypto(format!(
                "invalid SEP key handle length {}",
                handle.len()
            )));
        }
        let mut req = Box::new(SepKeySign {
            flags: 0,
            handle_len: handle.len() as u32,
            digest: *digest,
            sig_len: 0,
            signature: [0u8; SIG_MAX],
            handle: [0u8; HANDLE_MAX],
        });
        req.handle[..handle.len()].copy_from_slice(handle);
        self.ioctl_raw(IOC_SIGN, &mut *req, "SIGN")?;
        let slen = req.sig_len as usize;
        if slen == 0 || slen > SIG_MAX {
            return Err(IMessageError::Crypto(format!(
                "/dev/sep-key SIGN returned invalid sig_len {slen}"
            )));
        }
        Ok(req.signature[..slen].to_vec())
    }

    pub fn public_key(&self, handle: &[u8]) -> Result<[u8; PUB_LEN]> {
        if handle.is_empty() || handle.len() > HANDLE_MAX {
            return Err(IMessageError::Crypto(format!(
                "invalid SEP key handle length {}",
                handle.len()
            )));
        }
        let mut req = Box::new(SepKeyPublic {
            flags: 0,
            handle_len: handle.len() as u32,
            public_key: [0u8; PUB_LEN],
            reserved: [0u8; 3],
            handle: [0u8; HANDLE_MAX],
        });
        req.handle[..handle.len()].copy_from_slice(handle);
        self.ioctl_raw(IOC_PUBLIC, &mut *req, "PUBLIC")?;
        if req.public_key[0] != 0x04 {
            return Err(IMessageError::Crypto(
                "/dev/sep-key PUBLIC returned non-uncompressed P-256 public key".into(),
            ));
        }
        Ok(req.public_key)
    }

    pub fn attest(
        &self,
        skt: u32,
        skg: u32,
        handle: &[u8],
        salt: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>> {
        if handle.is_empty() || handle.len() > HANDLE_MAX {
            return Err(IMessageError::Crypto(format!(
                "invalid SEP key handle length {}",
                handle.len()
            )));
        }
        if salt.len() > ATTEST_SALT_MAX {
            return Err(IMessageError::Crypto(format!(
                "SEP attest salt length {} exceeds max {ATTEST_SALT_MAX}",
                salt.len()
            )));
        }
        if data.len() > ATTEST_DATA_MAX {
            return Err(IMessageError::Crypto(format!(
                "SEP attest data length {} exceeds max {ATTEST_DATA_MAX}",
                data.len()
            )));
        }
        let mut req = Box::new(SepKeyAttest {
            flags: 0,
            system_key_type: skt,
            system_key_gen: skg,
            handle_len: handle.len() as u32,
            salt_len: salt.len() as u32,
            data_len: data.len() as u32,
            attestation_len: 0,
            reserved: 0,
            handle: [0u8; HANDLE_MAX],
            salt: [0u8; ATTEST_SALT_MAX],
            data: [0u8; ATTEST_DATA_MAX],
            attestation: [0u8; ATTEST_MAX],
        });
        req.handle[..handle.len()].copy_from_slice(handle);
        req.salt[..salt.len()].copy_from_slice(salt);
        req.data[..data.len()].copy_from_slice(data);
        self.ioctl_raw(IOC_ATTEST, &mut *req, "ATTEST")?;
        let alen = req.attestation_len as usize;
        if alen == 0 || alen > ATTEST_MAX {
            return Err(IMessageError::Crypto(format!(
                "/dev/sep-key ATTEST returned invalid attestation_len {alen}"
            )));
        }
        Ok(req.attestation[..alen].to_vec())
    }

    pub fn syskey_pub(&self, skt: u32, skg: u32) -> Result<Vec<u8>> {
        let mut req = SepKeySyskeyPub {
            flags: 0,
            system_key_type: skt,
            system_key_gen: skg,
            pub_len: 0,
            reserved: [0u32; 2],
            public_key: [0u8; SYSKEY_PUB_MAX],
        };
        self.ioctl_raw(IOC_SYSKEY_PUB, &mut req, "SYSKEY_PUB")?;
        let plen = req.pub_len as usize;
        if plen == 0 || plen > SYSKEY_PUB_MAX {
            return Err(IMessageError::Crypto(format!(
                "/dev/sep-key SYSKEY_PUB returned invalid pub_len {plen}"
            )));
        }
        Ok(req.public_key[..plen].to_vec())
    }
}

#[cfg(target_os = "linux")]
impl SepKeyBackend for SepKeyDevice {
    fn info(&self) -> Result<SepKeyInfo> {
        SepKeyDevice::info(self)
    }

    fn create(&self) -> Result<(Vec<u8>, [u8; PUB_LEN])> {
        SepKeyDevice::create(self)
    }

    fn sign(&self, handle: &[u8], digest: &[u8; DIGEST_LEN]) -> Result<Vec<u8>> {
        SepKeyDevice::sign(self, handle, digest)
    }

    fn public_key(&self, handle: &[u8]) -> Result<[u8; PUB_LEN]> {
        SepKeyDevice::public_key(self, handle)
    }

    fn attest(
        &self,
        skt: u32,
        skg: u32,
        handle: &[u8],
        salt: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>> {
        SepKeyDevice::attest(self, skt, skg, handle, salt, data)
    }

    fn syskey_pub(&self, skt: u32, skg: u32) -> Result<Vec<u8>> {
        SepKeyDevice::syskey_pub(self, skt, skg)
    }
}

/// Non-Linux placeholder so library builds cleanly on macOS / BSD.
#[cfg(not(target_os = "linux"))]
pub struct SepKeyDevice;

#[cfg(not(target_os = "linux"))]
impl SepKeyDevice {
    pub fn open() -> Result<Self> {
        Err(IMessageError::Crypto(
            "/dev/sep-key is only available on Apple Silicon Linux".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_and_sizes_match_kernel_abi() {
        assert_eq!(IOC_INFO & 0xff, 0x20);
        assert_eq!((IOC_INFO >> 8) & 0xff, MAGIC);
        assert_eq!((IOC_INFO >> 16) & 0x3fff, 16);
        assert_eq!(IOC_INFO >> 30, IOC_READ);

        assert_eq!(IOC_CREATE & 0xff, 0x21);
        assert_eq!((IOC_CREATE >> 16) & 0x3fff, 2124);
        assert_eq!(IOC_CREATE >> 30, IOC_READ | IOC_WRITE);

        assert_eq!(IOC_SIGN & 0xff, 0x22);
        assert_eq!((IOC_SIGN >> 16) & 0x3fff, 2164);

        assert_eq!(IOC_PUBLIC & 0xff, 0x23);
        assert_eq!((IOC_PUBLIC >> 16) & 0x3fff, 2124);

        assert_eq!(IOC_ATTEST & 0xff, 0x2b);
        assert_eq!((IOC_ATTEST >> 16) & 0x3fff, 6752);

        assert_eq!(IOC_SYSKEY_PUB & 0xff, 0x2c);
        assert_eq!((IOC_SYSKEY_PUB >> 16) & 0x3fff, 152);
    }
}

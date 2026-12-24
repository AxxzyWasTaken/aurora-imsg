//! Deterministic Apple `NSKeyedArchiver`, `streamtyped` `NSAttributedString`,
//! and `SecurityFoundation` IES P-256/P-384 codecs (`src/nsarchive.rs`).
//!
//! # Components
//!
//! 1. **`NSKeyedArchiver` decoder & encoder** ([`expand_root`],
//!    [`NsKeyedArchiveBuilder`]): expands `$archiver` / `$top` / `$objects` /
//!    `CF$UID` graphs with cycle detection and strict depth/node budgets, and
//!    writes deterministic `bplist00` archives for `LPLinkMetadata`,
//!    `NSAttributedString` (`ati`), and `SFIESCiphertext`.
//! 2. **`streamtyped` `NSAttributedString` codec**
//!    ([`StreamtypedAttributedString`], [`parse_streamtyped_attributed_string`],
//!    [`encode_streamtyped_attributed_string`]): parses and emits Apple's
//!    legacy `NSArchiver` typed-stream attributed strings used in CloudKit
//!    `MessageEncryptedV3` (`msgProto` field 4).
//! 3. **Apple IES P-256 / P-384 codec** ([`IesCiphertext`], [`ies_encrypt_p256`],
//!    [`ies_decrypt_p256`], [`ies_encrypt_p384`], [`ies_decrypt_p384`],
//!    [`encode_ies_archive`], [`parse_ies_archive`]): ANSI X9.63 KDF +
//!    AES-256-GCM (16-byte IV/tag) used for Octagon TLK shares.

use crate::error::{IMessageError, Result};
use crate::messages::{write_bplist, BValue};
use aes_gcm::aead::generic_array::typenum::U16;
use aes_gcm::aead::{Aead, Nonce, Payload};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, KeyInit};
use num_bigint::BigUint;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha384};
use std::collections::{BTreeMap, HashMap, HashSet};
use zeroize::Zeroize;

/// Maximum recursion depth allowed when expanding an `NSKeyedArchiver` graph.
const MAX_ARCHIVE_DEPTH: usize = 64;

/// Maximum total object expansions allowed per archive (anti-billion-laughs guard).
const MAX_ARCHIVE_NODES: usize = 65_536;

/// Maximum serialized `streamtyped` input size (16 MiB).
const MAX_STREAMTYPED_LEN: usize = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// NSKeyedArchiver decoder
// ---------------------------------------------------------------------------

/// Expand an `NSKeyedArchiver` binary (or XML) plist into a resolved
/// [`plist::Value`] tree by following `$top.root` through `$objects`.
///
/// Enforces cycle detection, maximum depth (`64`), and maximum node visits
/// (`65_536`) so hostile or malformed archives cannot trigger stack overflow or
/// exponential blowup.
pub fn expand_root(archive_bytes: &[u8]) -> Result<plist::Value> {
    let val: plist::Value = plist::from_bytes(archive_bytes)
        .map_err(|e| IMessageError::Plist(format!("NSKeyedArchiver plist: {e}")))?;
    let dict = val
        .as_dictionary()
        .ok_or_else(|| IMessageError::Plist("NSKeyedArchiver root is not a dictionary".into()))?;

    let archiver = dict
        .get("$archiver")
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Plist("missing $archiver".into()))?;
    if archiver != "NSKeyedArchiver" {
        return Err(IMessageError::Plist(format!(
            "unexpected $archiver '{archiver}'"
        )));
    }

    let objects = dict
        .get("$objects")
        .and_then(plist::Value::as_array)
        .ok_or_else(|| IMessageError::Plist("NSKeyedArchiver missing $objects array".into()))?;

    let top = dict
        .get("$top")
        .and_then(plist::Value::as_dictionary)
        .ok_or_else(|| IMessageError::Plist("NSKeyedArchiver missing $top dict".into()))?;

    let mut ctx = ExpandCtx {
        objects,
        visiting: HashSet::new(),
        nodes_visited: 0,
    };
    if let Some(root_val) = top.get("root") {
        return ctx.expand_value(root_val, 0);
    }
    if top.is_empty() {
        return Err(IMessageError::Plist("NSKeyedArchiver $top is empty".into()));
    }
    // Apple SecurityFoundation (e.g. SFIESCiphertext in CKKS TlkShare.wrappedkey)
    // stores the archived object's fields directly in `$top` without a `"root"` key.
    let mut expanded_top = plist::Dictionary::new();
    for (k, v) in top {
        if !ctx.is_null_uid(v) {
            expanded_top.insert(k.clone(), ctx.expand_value(v, 0)?);
        }
    }
    Ok(plist::Value::Dictionary(expanded_top))
}

struct ExpandCtx<'a> {
    objects: &'a [plist::Value],
    visiting: HashSet<usize>,
    nodes_visited: usize,
}

impl<'a> ExpandCtx<'a> {
    fn extract_uid(val: &plist::Value) -> Option<usize> {
        if let Some(uid) = val.as_uid() {
            return usize::try_from(uid.get()).ok();
        }
        if let Some(d) = val.as_dictionary() {
            if d.len() == 1 {
                if let Some(v) = d.get("CF$UID").and_then(plist::Value::as_unsigned_integer) {
                    return usize::try_from(v).ok();
                }
            }
        }
        None
    }

    fn resolve_classname(&self, obj_dict: &plist::Dictionary) -> Option<String> {
        let class_uid = obj_dict.get("$class").and_then(Self::extract_uid)?;
        let class_dict = self.objects.get(class_uid)?.as_dictionary()?;
        class_dict
            .get("$classname")
            .and_then(plist::Value::as_string)
            .map(str::to_owned)
    }

    fn is_null_uid(&self, val: &plist::Value) -> bool {
        let Some(uid) = Self::extract_uid(val) else {
            return false;
        };
        if uid == 0 {
            return self
                .objects
                .first()
                .and_then(plist::Value::as_string)
                .is_none_or(|s| s == "$null");
        }
        self.objects
            .get(uid)
            .and_then(plist::Value::as_string)
            .is_some_and(|s| s == "$null")
    }

    fn expand_uid(&mut self, uid: usize, depth: usize) -> Result<plist::Value> {
        if depth > MAX_ARCHIVE_DEPTH {
            return Err(IMessageError::Plist(
                "NSKeyedArchiver maximum nesting depth exceeded".into(),
            ));
        }
        self.nodes_visited += 1;
        if self.nodes_visited > MAX_ARCHIVE_NODES {
            return Err(IMessageError::Plist(
                "NSKeyedArchiver maximum object budget exceeded".into(),
            ));
        }
        let target = self.objects.get(uid).ok_or_else(|| {
            IMessageError::Plist(format!("NSKeyedArchiver UID {uid} out of bounds"))
        })?;
        if !self.visiting.insert(uid) {
            return Err(IMessageError::Plist(format!(
                "NSKeyedArchiver reference cycle at UID {uid}"
            )));
        }
        let result = self.expand_object(target, depth + 1);
        self.visiting.remove(&uid);
        result
    }

    fn expand_value(&mut self, val: &plist::Value, depth: usize) -> Result<plist::Value> {
        if let Some(uid) = Self::extract_uid(val) {
            return self.expand_uid(uid, depth);
        }
        self.expand_object(val, depth)
    }

    fn expand_object(&mut self, val: &plist::Value, depth: usize) -> Result<plist::Value> {
        if depth > MAX_ARCHIVE_DEPTH {
            return Err(IMessageError::Plist(
                "NSKeyedArchiver maximum nesting depth exceeded".into(),
            ));
        }
        match val {
            plist::Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    if !self.is_null_uid(item) {
                        out.push(self.expand_value(item, depth + 1)?);
                    }
                }
                Ok(plist::Value::Array(out))
            }
            plist::Value::Dictionary(d) => {
                let classname = self.resolve_classname(d);
                match classname.as_deref() {
                    Some("NSString" | "NSMutableString") => {
                        if let Some(s) = d.get("NS.string") {
                            return self.expand_value(s, depth + 1);
                        }
                    }
                    Some("NSData" | "NSMutableData") => {
                        if let Some(b) = d.get("NS.data") {
                            return self.expand_value(b, depth + 1);
                        }
                    }
                    Some(
                        "NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet" | "NSOrderedSet"
                        | "NSMutableOrderedSet",
                    ) => {
                        if let Some(items) = d.get("NS.objects").and_then(plist::Value::as_array) {
                            let mut out = Vec::with_capacity(items.len());
                            for item in items {
                                if !self.is_null_uid(item) {
                                    out.push(self.expand_value(item, depth + 1)?);
                                }
                            }
                            return Ok(plist::Value::Array(out));
                        }
                    }
                    Some("NSDictionary" | "NSMutableDictionary") => {
                        if let (Some(keys), Some(vals)) = (
                            d.get("NS.keys").and_then(plist::Value::as_array),
                            d.get("NS.objects").and_then(plist::Value::as_array),
                        ) {
                            let mut out = plist::Dictionary::new();
                            for (k, v) in keys.iter().zip(vals.iter()) {
                                let ek = self.expand_value(k, depth + 1)?;
                                if let Some(ks) = ek.as_string() {
                                    if !self.is_null_uid(v) {
                                        let ev = self.expand_value(v, depth + 1)?;
                                        out.insert(ks.to_owned(), ev);
                                    }
                                }
                            }
                            return Ok(plist::Value::Dictionary(out));
                        }
                    }
                    Some("NSURL") => {
                        let rel = d
                            .get("NS.relative")
                            .filter(|v| !self.is_null_uid(v))
                            .map(|v| self.expand_value(v, depth + 1))
                            .transpose()?
                            .and_then(|v| v.into_string());
                        let base = d
                            .get("NS.base")
                            .filter(|v| !self.is_null_uid(v))
                            .map(|v| self.expand_value(v, depth + 1))
                            .transpose()?
                            .and_then(|v| v.into_string());
                        if let Some(r) = rel {
                            let resolved = match base {
                                Some(b) if !r.contains("://") => {
                                    format!("{}/{}", b.trim_end_matches('/'), r.trim_start_matches('/'))
                                }
                                _ => r,
                            };
                            return Ok(plist::Value::String(resolved));
                        }
                    }
                    Some("NSDate") => {
                        if let Some(t) = d.get("NS.time") {
                            return self.expand_value(t, depth + 1);
                        }
                    }
                    Some("NSUUID") => {
                        if let Some(b) = d.get("NS.uuidbytes") {
                            return self.expand_value(b, depth + 1);
                        }
                    }
                    _ => {}
                }

                let mut out = plist::Dictionary::new();
                if let Some(cls) = classname {
                    out.insert("$classname".into(), plist::Value::String(cls));
                }
                for (k, v) in d {
                    if k == "$class" || self.is_null_uid(v) {
                        continue;
                    }
                    let expanded = self.expand_value(v, depth + 1)?;
                    out.insert(k.clone(), expanded);
                }
                Ok(plist::Value::Dictionary(out))
            }
            plist::Value::String(s) if s == "$null" => Ok(plist::Value::String(String::new())),
            other => Ok(other.clone()),
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic NSKeyedArchiver encoder
// ---------------------------------------------------------------------------

/// Deterministic `NSKeyedArchiver` binary plist builder.
///
/// Assigns sequential UIDs starting from `0` (`"$null"`), deduplicates class
/// descriptors, and serializes via [`crate::messages::write_bplist`].
pub struct NsKeyedArchiveBuilder {
    objects: Vec<BValue>,
    classes: HashMap<String, u64>,
}

impl Default for NsKeyedArchiveBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl NsKeyedArchiveBuilder {
    /// Create a fresh archive builder with object `0` initialized to `"$null"`.
    pub fn new() -> Self {
        Self {
            objects: vec![BValue::str("$null")],
            classes: HashMap::new(),
        }
    }

    /// Append a raw [`BValue`] to `$objects` and return its UID.
    pub fn add_value(&mut self, val: BValue) -> u64 {
        let uid = self.objects.len() as u64;
        self.objects.push(val);
        uid
    }

    /// Append a UTF-8 string to `$objects` and return its UID.
    pub fn add_string(&mut self, s: &str) -> u64 {
        self.add_value(BValue::str(s))
    }

    /// Append raw bytes to `$objects` and return its UID.
    pub fn add_data(&mut self, data: &[u8]) -> u64 {
        self.add_value(BValue::data(data))
    }

    /// Register (or reuse) an Objective-C `$class` descriptor (`$classes` +
    /// `$classname`) and return its UID.
    pub fn intern_class(&mut self, classname: &str, superclasses: &[&str]) -> u64 {
        if let Some(&uid) = self.classes.get(classname) {
            return uid;
        }
        let mut chain = Vec::with_capacity(1 + superclasses.len());
        chain.push(BValue::str(classname));
        for sc in superclasses {
            chain.push(BValue::str(sc));
        }
        let uid = self.add_value(BValue::Dict(vec![
            ("$classes".into(), BValue::Array(chain)),
            ("$classname".into(), BValue::str(classname)),
        ]));
        self.classes.insert(classname.to_owned(), uid);
        uid
    }

    /// Encode an `NSURL` object (`NS.base = $null`, `NS.relative = url`).
    pub fn add_nsurl(&mut self, url: &str) -> u64 {
        let rel_uid = self.add_string(url);
        let cls_uid = self.intern_class("NSURL", &["NSObject"]);
        self.add_value(BValue::Dict(vec![
            ("$class".into(), BValue::Uid(cls_uid)),
            ("NS.base".into(), BValue::Uid(0)),
            ("NS.relative".into(), BValue::Uid(rel_uid)),
        ]))
    }

    /// Encode an `NSArray` object containing the given child UIDs.
    pub fn add_nsarray(&mut self, items: Vec<u64>) -> u64 {
        let cls_uid = self.intern_class("NSArray", &["NSObject"]);
        self.add_value(BValue::Dict(vec![
            ("$class".into(), BValue::Uid(cls_uid)),
            (
                "NS.objects".into(),
                BValue::Array(items.into_iter().map(BValue::Uid).collect()),
            ),
        ]))
    }

    /// Encode an `NSDictionary` object from `(key_uid, value_uid)` pairs.
    pub fn add_nsdict(&mut self, entries: Vec<(u64, u64)>) -> u64 {
        let cls_uid = self.intern_class("NSDictionary", &["NSObject"]);
        let mut keys = Vec::with_capacity(entries.len());
        let mut vals = Vec::with_capacity(entries.len());
        for (k, v) in entries {
            keys.push(BValue::Uid(k));
            vals.push(BValue::Uid(v));
        }
        self.add_value(BValue::Dict(vec![
            ("$class".into(), BValue::Uid(cls_uid)),
            ("NS.keys".into(), BValue::Array(keys)),
            ("NS.objects".into(), BValue::Array(vals)),
        ]))
    }

    /// Encode an arbitrary Objective-C keyed object with `$class = class_uid`.
    pub fn add_object(&mut self, class_uid: u64, mut fields: Vec<(String, BValue)>) -> u64 {
        fields.insert(0, ("$class".into(), BValue::Uid(class_uid)));
        self.add_value(BValue::Dict(fields))
    }

    /// Finalize the archive into a deterministic `bplist00` byte vector with
    /// `$top.root = root_uid`.
    pub fn finish(self, root_uid: u64) -> Vec<u8> {
        let root = BValue::Dict(vec![
            ("$archiver".into(), BValue::str("NSKeyedArchiver")),
            ("$objects".into(), BValue::Array(self.objects)),
            (
                "$top".into(),
                BValue::Dict(vec![("root".into(), BValue::Uid(root_uid))]),
            ),
            ("$version".into(), BValue::UInt(100_000)),
        ]);
        write_bplist(&root)
    }
}

// ---------------------------------------------------------------------------
// streamtyped NSAttributedString codec (NSArchiver typed-stream format)
// ---------------------------------------------------------------------------

/// One attribute run inside a `streamtyped` `NSAttributedString`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamtypedAttributeRun {
    /// Character/UTF-16 offset where this attribute run starts.
    pub location: usize,
    /// Length of this attribute run.
    pub length: usize,
    /// Key-value attributes applied to this span.
    pub attributes: BTreeMap<String, String>,
}

/// Decoded `streamtyped` `NSAttributedString` (CloudKit `msgProto` field 4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamtypedAttributedString {
    /// Decoded UTF-8 message text.
    pub text: String,
    /// Decoded attribute runs (if present).
    pub runs: Vec<StreamtypedAttributeRun>,
}

/// Canonical Apple `streamtyped` header for an `NSAttributedString` wrapping
/// an `NSString` (`\x04\x0bstreamtyped` + version 1000 + class descriptors).
const STREAMTYPED_MAGIC: &[u8] = b"\x04\x0bstreamtyped";
const STREAMTYPED_NSATTRIBUTED_PREFIX: &[u8] =
    b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString\x00\x84\x84\x08NSObject\x00\x85\x92\x84\x84\x84\x08NSString\x01\x94\x84\x01+";

fn encode_typedstream_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x81);
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u32).to_le_bytes());
    }
}

fn read_typedstream_len(data: &[u8], pos: &mut usize) -> Result<usize> {
    let first = *data
        .get(*pos)
        .ok_or_else(|| IMessageError::Plist("streamtyped truncated length".into()))?;
    *pos += 1;
    match first {
        0x00..=0x7f => Ok(usize::from(first)),
        0x81 => {
            let end = *pos + 2;
            let bytes = data
                .get(*pos..end)
                .ok_or_else(|| IMessageError::Plist("streamtyped truncated u16 len".into()))?;
            *pos = end;
            Ok(usize::from(u16::from_le_bytes([bytes[0], bytes[1]])))
        }
        0x82 | 0x83 => {
            let end = *pos + 4;
            let bytes = data
                .get(*pos..end)
                .ok_or_else(|| IMessageError::Plist("streamtyped truncated u32 len".into()))?;
            *pos = end;
            let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            usize::try_from(v)
                .map_err(|_| IMessageError::Plist("streamtyped length overflow".into()))
        }
        other => Err(IMessageError::Plist(format!(
            "streamtyped unsupported length prefix 0x{other:02x}"
        ))),
    }
}

/// Encode text and optional attribute runs as an Apple `streamtyped`
/// `NSAttributedString` binary blob.
pub fn encode_streamtyped_attributed_string(
    text: &str,
    runs: &[StreamtypedAttributeRun],
) -> Vec<u8> {
    let text_bytes = text.as_bytes();
    let mut out = Vec::with_capacity(STREAMTYPED_NSATTRIBUTED_PREFIX.len() + text_bytes.len() + 32);
    out.extend_from_slice(STREAMTYPED_NSATTRIBUTED_PREFIX);
    encode_typedstream_len(&mut out, text_bytes.len());
    out.extend_from_slice(text_bytes);
    out.push(0x86); // end NSString

    // Encode run table when provided.
    if !runs.is_empty() {
        out.extend_from_slice(b"\x84\x01iI");
        encode_typedstream_len(&mut out, runs.len());
        for run in runs {
            encode_typedstream_len(&mut out, run.location);
            encode_typedstream_len(&mut out, run.length);
            encode_typedstream_len(&mut out, run.attributes.len());
            for (k, v) in &run.attributes {
                encode_typedstream_len(&mut out, k.len());
                out.extend_from_slice(k.as_bytes());
                encode_typedstream_len(&mut out, v.len());
                out.extend_from_slice(v.as_bytes());
            }
        }
    }
    out.push(0x86); // end NSAttributedString
    out
}

/// Parse an Apple `streamtyped` `NSAttributedString` blob (such as CloudKit
/// `MessageEncryptedV3` `msgProto` field 4).
pub fn parse_streamtyped_attributed_string(data: &[u8]) -> Result<StreamtypedAttributedString> {
    if data.len() > MAX_STREAMTYPED_LEN {
        return Err(IMessageError::Plist("streamtyped blob too large".into()));
    }
    if !data.starts_with(STREAMTYPED_MAGIC) {
        return Err(IMessageError::Plist(
            "not an Apple streamtyped NSAttributedString".into(),
        ));
    }

    // Locate the NSString content marker `\x01+` after the `NSString` class token.
    let search_start = data
        .windows(8)
        .position(|w| w == b"NSString")
        .map(|p| p + 8)
        .unwrap_or(STREAMTYPED_MAGIC.len());

    let marker_rel = data[search_start..]
        .windows(2)
        .position(|w| w == [0x01, b'+'])
        .ok_or_else(|| {
            IMessageError::Plist("streamtyped missing NSString '\\x01+' marker".into())
        })?;
    let mut pos = search_start + marker_rel + 2;
    let text_len = read_typedstream_len(data, &mut pos)?;
    let text_end = pos
        .checked_add(text_len)
        .ok_or_else(|| IMessageError::Plist("streamtyped string length overflow".into()))?;
    let text_slice = data
        .get(pos..text_end)
        .ok_or_else(|| IMessageError::Plist("streamtyped truncated UTF-8 body".into()))?;
    let text = String::from_utf8(text_slice.to_vec())
        .map_err(|e| IMessageError::Plist(format!("streamtyped invalid UTF-8: {e}")))?;
    pos = text_end;

    // Parse optional encoded runs if present right after `\x86\x84\x01iI`.
    let mut runs = Vec::new();
    if data.get(pos..pos + 5) == Some(b"\x86\x84\x01iI") {
        pos += 5;
        if let Ok(run_count) = read_typedstream_len(data, &mut pos) {
            let capped = run_count.min(4096);
            for _ in 0..capped {
                let Ok(location) = read_typedstream_len(data, &mut pos) else {
                    break;
                };
                let Ok(length) = read_typedstream_len(data, &mut pos) else {
                    break;
                };
                let Ok(attr_count) = read_typedstream_len(data, &mut pos) else {
                    break;
                };
                let mut attributes = BTreeMap::new();
                for _ in 0..attr_count.min(256) {
                    let Ok(klen) = read_typedstream_len(data, &mut pos) else {
                        break;
                    };
                    let Some(kb) = data.get(pos..pos.saturating_add(klen)) else {
                        break;
                    };
                    pos += klen;
                    let Ok(vlen) = read_typedstream_len(data, &mut pos) else {
                        break;
                    };
                    let Some(vb) = data.get(pos..pos.saturating_add(vlen)) else {
                        break;
                    };
                    pos += vlen;
                    if let (Ok(k), Ok(v)) = (std::str::from_utf8(kb), std::str::from_utf8(vb)) {
                        attributes.insert(k.to_owned(), v.to_owned());
                    }
                }
                runs.push(StreamtypedAttributeRun {
                    location,
                    length,
                    attributes,
                });
            }
        }
    }

    Ok(StreamtypedAttributedString { text, runs })
}

// ---------------------------------------------------------------------------
// Apple IES P-256 / P-384 encrypted blob codec (Octagon TLK shares)
// ---------------------------------------------------------------------------

/// `SecurityFoundation` `SFIESCiphertext` wire components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IesCiphertext {
    /// Ephemeral uncompressed SEC-1 EC public key (`0x04 || x || y`: 65B for P-256, 97B for P-384).
    pub ephemeral_public_key: Vec<u8>,
    /// AES-256-GCM ciphertext bytes (without trailing tag).
    pub ciphertext: Vec<u8>,
    /// 16-byte AES-GCM authentication tag (`SFAuthenticationCode`).
    pub auth_code: Vec<u8>,
}

fn ansi_x963_kdf_sha256(shared_secret: &[u8], shared_info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter = 1u32;
    while out.len() < out_len {
        let mut h = Sha256::new();
        h.update(shared_secret);
        h.update(counter.to_be_bytes());
        h.update(shared_info);
        out.extend_from_slice(&h.finalize());
        counter = counter.checked_add(1).expect("X9.63 counter overflow");
    }
    out.truncate(out_len);
    out
}

fn ansi_x963_kdf_sha384(shared_secret: &[u8], shared_info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter = 1u32;
    while out.len() < out_len {
        let mut h = Sha384::new();
        h.update(shared_secret);
        h.update(counter.to_be_bytes());
        h.update(shared_info);
        out.extend_from_slice(&h.finalize());
        counter = counter.checked_add(1).expect("X9.63 counter overflow");
    }
    out.truncate(out_len);
    out
}

fn ies_gcm_encrypt(key_and_iv: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let key = &key_and_iv[..32];
    let iv = &key_and_iv[32..48];
    let cipher = AesGcm::<Aes256, U16>::new_from_slice(key)
        .map_err(|e| IMessageError::Crypto(format!("IES GCM key: {e}")))?;
    let ct_with_tag = cipher
        .encrypt(
            Nonce::<AesGcm<Aes256, U16>>::from_slice(iv),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| IMessageError::Crypto("IES GCM encrypt failed".into()))?;
    let split = ct_with_tag.len() - 16;
    Ok((ct_with_tag[..split].to_vec(), ct_with_tag[split..].to_vec()))
}

fn ies_gcm_decrypt(
    key_and_iv: &[u8],
    ciphertext: &[u8],
    auth_code: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if auth_code.len() != 16 {
        return Err(IMessageError::Crypto(format!(
            "IES auth_code must be 16 bytes (got {})",
            auth_code.len()
        )));
    }
    let key = &key_and_iv[..32];
    let iv = &key_and_iv[32..48];
    let cipher = AesGcm::<Aes256, U16>::new_from_slice(key)
        .map_err(|e| IMessageError::Crypto(format!("IES GCM key: {e}")))?;
    let mut combined = Vec::with_capacity(ciphertext.len() + 16);
    combined.extend_from_slice(ciphertext);
    combined.extend_from_slice(auth_code);
    cipher
        .decrypt(
            Nonce::<AesGcm<Aes256, U16>>::from_slice(iv),
            Payload {
                msg: &combined,
                aad,
            },
        )
        .map_err(|_| IMessageError::Crypto("IES GCM decrypt/authentication failed".into()))
}

/// Encrypt `plaintext` to a P-256 uncompressed SEC-1 public key (`65` bytes)
/// using Apple IES (P-256 ECDH + ANSI X9.63 SHA-256 + AES-256-GCM).
pub fn ies_encrypt_p256(
    peer_pub_uncompressed: &[u8],
    plaintext: &[u8],
    shared_info: &[u8],
) -> Result<IesCiphertext> {
    if peer_pub_uncompressed.len() != 65 || peer_pub_uncompressed[0] != 0x04 {
        return Err(IMessageError::Crypto(
            "IES P-256 peer public key must be 65-byte uncompressed SEC-1".into(),
        ));
    }
    let peer_xy = (
        peer_pub_uncompressed[1..33].to_vec(),
        peer_pub_uncompressed[33..65].to_vec(),
    );
    let mut eph_sk = [0u8; 32];
    loop {
        rand::rngs::OsRng.fill_bytes(&mut eph_sk);
        let d = BigUint::from_bytes_be(&eph_sk);
        if d > BigUint::from(0u32) && d < crate::p256::order() {
            break;
        }
    }
    let eph_pub = crate::p256::public_from_scalar(&eph_sk);
    let mut shared = crate::p256::ecdh_xy(&eph_sk, &peer_xy)?;
    eph_sk.zeroize();

    let mut kdf_info = Vec::with_capacity(eph_pub.len() + shared_info.len());
    kdf_info.extend_from_slice(&eph_pub);
    kdf_info.extend_from_slice(shared_info);
    let mut derived = ansi_x963_kdf_sha256(&shared, &kdf_info, 48);
    shared.zeroize();

    let (ciphertext, auth_code) = ies_gcm_encrypt(&derived, plaintext, shared_info)?;
    derived.zeroize();
    Ok(IesCiphertext {
        ephemeral_public_key: eph_pub,
        ciphertext,
        auth_code,
    })
}

/// Decrypt a P-256 [`IesCiphertext`] using a 32-byte P-256 private scalar.
pub fn ies_decrypt_p256(
    priv_scalar: &[u8],
    blob: &IesCiphertext,
    shared_info: &[u8],
) -> Result<Vec<u8>> {
    if blob.ephemeral_public_key.len() != 65 || blob.ephemeral_public_key[0] != 0x04 {
        return Err(IMessageError::Crypto(
            "IES P-256 ephemeral key must be 65-byte uncompressed SEC-1".into(),
        ));
    }
    let eph_xy = (
        blob.ephemeral_public_key[1..33].to_vec(),
        blob.ephemeral_public_key[33..65].to_vec(),
    );
    let mut shared = crate::p256::ecdh_xy(priv_scalar, &eph_xy)?;
    let mut kdf_info = Vec::with_capacity(blob.ephemeral_public_key.len() + shared_info.len());
    kdf_info.extend_from_slice(&blob.ephemeral_public_key);
    kdf_info.extend_from_slice(shared_info);
    let mut derived = ansi_x963_kdf_sha256(&shared, &kdf_info, 48);
    shared.zeroize();

    let pt = ies_gcm_decrypt(&derived, &blob.ciphertext, &blob.auth_code, shared_info);
    derived.zeroize();
    pt
}

/// Encrypt `plaintext` to a P-384 uncompressed SEC-1 public key (`97` bytes)
/// using Apple IES (P-384 ECDH + ANSI X9.63 SHA-384 + AES-256-GCM).
pub fn ies_encrypt_p384(
    peer_pub_uncompressed: &[u8],
    plaintext: &[u8],
    shared_info: &[u8],
) -> Result<IesCiphertext> {
    if peer_pub_uncompressed.len() != 97 || peer_pub_uncompressed[0] != 0x04 {
        return Err(IMessageError::Crypto(
            "IES P-384 peer public key must be 97-byte uncompressed SEC-1".into(),
        ));
    }
    let order384 = BigUint::parse_bytes(
        b"ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        16,
    )
    .unwrap();
    let mut eph_sk = [0u8; 48];
    loop {
        rand::rngs::OsRng.fill_bytes(&mut eph_sk);
        let d = BigUint::from_bytes_be(&eph_sk);
        if d > BigUint::from(0u32) && d < order384 {
            break;
        }
    }
    let eph_pub = crate::p384::public_from_scalar(&eph_sk);
    let mut shared = crate::p384::ecdh(&eph_sk, peer_pub_uncompressed)?;
    eph_sk.zeroize();

    let mut kdf_info = Vec::with_capacity(eph_pub.len() + shared_info.len());
    kdf_info.extend_from_slice(&eph_pub);
    kdf_info.extend_from_slice(shared_info);
    let mut derived = ansi_x963_kdf_sha384(&shared, &kdf_info, 48);
    shared.zeroize();

    let (ciphertext, auth_code) = ies_gcm_encrypt(&derived, plaintext, shared_info)?;
    derived.zeroize();
    Ok(IesCiphertext {
        ephemeral_public_key: eph_pub,
        ciphertext,
        auth_code,
    })
}

/// Decrypt a P-384 [`IesCiphertext`] using a 48-byte P-384 private scalar
/// (or a 145-byte Apple X9.63 private key blob).
pub fn ies_decrypt_p384(
    priv_key_or_scalar: &[u8],
    blob: &IesCiphertext,
    shared_info: &[u8],
) -> Result<Vec<u8>> {
    let mut scalar = crate::p384::priv_scalar_from_apple(priv_key_or_scalar)?;
    let mut shared = crate::p384::ecdh(&scalar, &blob.ephemeral_public_key)?;
    scalar.zeroize();

    let mut kdf_info = Vec::with_capacity(blob.ephemeral_public_key.len() + shared_info.len());
    kdf_info.extend_from_slice(&blob.ephemeral_public_key);
    kdf_info.extend_from_slice(shared_info);
    let mut derived = ansi_x963_kdf_sha384(&shared, &kdf_info, 48);
    shared.zeroize();

    let pt = ies_gcm_decrypt(&derived, &blob.ciphertext, &blob.auth_code, shared_info);
    derived.zeroize();
    pt
}

/// Encode an [`IesCiphertext`] as an `NSKeyedArchiver` `SFIESCiphertext` bplist
/// matching Apple's `SecurityFoundation` archive layout.
pub fn encode_ies_archive(ct: &IesCiphertext) -> Vec<u8> {
    let mut b = NsKeyedArchiveBuilder::new();
    let eph_data_uid = b.add_data(&ct.ephemeral_public_key);
    let ec_pub_cls = b.intern_class("_SFECPublicKey", &["_SFPublicKey", "_SFKey", "NSObject"]);
    let eph_pub_uid = b.add_object(
        ec_pub_cls,
        vec![("SFKeyData".into(), BValue::Uid(eph_data_uid))],
    );
    let ct_uid = b.add_data(&ct.ciphertext);
    let tag_uid = b.add_data(&ct.auth_code);
    let ies_cls = b.intern_class("_SFIESCiphertext", &["_SFCiphertext", "NSObject"]);
    let root = b.add_object(
        ies_cls,
        vec![
            ("SFEphemeralPublicKey".into(), BValue::Uid(eph_pub_uid)),
            ("SFCiphertext".into(), BValue::Uid(ct_uid)),
            ("SFAuthenticationCode".into(), BValue::Uid(tag_uid)),
        ],
    );
    b.finish(root)
}

/// Decode an `NSKeyedArchiver` `SFIESCiphertext` bplist into an [`IesCiphertext`].
pub fn parse_ies_archive(bplist: &[u8]) -> Result<IesCiphertext> {
    let expanded = expand_root(bplist)?;
    let d = expanded
        .as_dictionary()
        .ok_or_else(|| IMessageError::Plist("SFIESCiphertext root not a dict".into()))?;
    let eph_pub = match d.get("SFEphemeralPublicKey") {
        Some(plist::Value::Data(b)) => b.clone(),
        Some(plist::Value::Dictionary(kd)) => kd
            .get("SFKeyData")
            .or_else(|| kd.get("data"))
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| {
                IMessageError::Plist("SFEphemeralPublicKey missing SFKeyData".into())
            })?,
        _ => {
            return Err(IMessageError::Plist(
                "SFIESCiphertext missing SFEphemeralPublicKey".into(),
            ));
        }
    };
    let ciphertext = d
        .get("SFCiphertext")
        .and_then(plist::Value::as_data)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| IMessageError::Plist("SFIESCiphertext missing SFCiphertext".into()))?;
    let auth_code = d
        .get("SFAuthenticationCode")
        .and_then(plist::Value::as_data)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| {
            IMessageError::Plist("SFIESCiphertext missing SFAuthenticationCode".into())
        })?;
    Ok(IesCiphertext {
        ephemeral_public_key: eph_pub,
        ciphertext,
        auth_code,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyed_archive_roundtrip_and_cycle_rejection() {
        let mut b = NsKeyedArchiveBuilder::new();
        let url_uid = b.add_nsurl("https://www.apple.com");
        let title_uid = b.add_string("Apple");
        let k_uid = b.add_string("k");
        let v_uid = b.add_string("v");
        let dict_uid = b.add_nsdict(vec![(k_uid, v_uid)]);
        let cls = b.intern_class("LPLinkMetadata", &["NSObject"]);
        let root = b.add_object(
            cls,
            vec![
                ("URL".into(), BValue::Uid(url_uid)),
                ("title".into(), BValue::Uid(title_uid)),
                ("extra".into(), BValue::Uid(dict_uid)),
            ],
        );
        let bytes = b.finish(root);

        let expanded = expand_root(&bytes).unwrap();
        let d = expanded.as_dictionary().unwrap();
        assert_eq!(d.get("$classname").and_then(plist::Value::as_string), Some("LPLinkMetadata"));
        assert_eq!(d.get("URL").and_then(plist::Value::as_string), Some("https://www.apple.com"));
        assert_eq!(d.get("title").and_then(plist::Value::as_string), Some("Apple"));
        assert_eq!(
            d.get("extra")
                .and_then(plist::Value::as_dictionary)
                .and_then(|m| m.get("k"))
                .and_then(plist::Value::as_string),
            Some("v")
        );

        // Craft a cyclic archive (UID 1 references UID 1) and verify rejection.
        let cyclic = write_bplist(&BValue::Dict(vec![
            ("$archiver".into(), BValue::str("NSKeyedArchiver")),
            (
                "$objects".into(),
                BValue::Array(vec![
                    BValue::str("$null"),
                    BValue::Dict(vec![("self".into(), BValue::Uid(1))]),
                ]),
            ),
            ("$top".into(), BValue::Dict(vec![("root".into(), BValue::Uid(1))])),
            ("$version".into(), BValue::UInt(100_000)),
        ]));
        assert!(expand_root(&cyclic).is_err());
    }

    #[test]
    fn streamtyped_roundtrip_short_and_long_with_runs() {
        let mut attrs = BTreeMap::new();
        attrs.insert("__kIMTextBoldAttributeName".into(), "1".into());
        let runs = vec![StreamtypedAttributeRun {
            location: 0,
            length: 5,
            attributes: attrs,
        }];
        let blob = encode_streamtyped_attributed_string("Hello world 🎉", &runs);
        let parsed = parse_streamtyped_attributed_string(&blob).unwrap();
        assert_eq!(parsed.text, "Hello world 🎉");
        assert_eq!(parsed.runs, runs);

        // Long string (> 127 bytes, exercises 0x81 u16le length prefix).
        let long_text = "A".repeat(300);
        let long_blob = encode_streamtyped_attributed_string(&long_text, &[]);
        let parsed_long = parse_streamtyped_attributed_string(&long_blob).unwrap();
        assert_eq!(parsed_long.text, long_text);
    }

    #[test]
    fn ies_p256_and_p384_archive_roundtrip() {
        // P-256
        let sk256 = [0x33u8; 32];
        let pk256 = crate::p256::public_from_scalar(&sk256);
        let ct256 = ies_encrypt_p256(&pk256, b"tlk-secret-256", b"octagon-tlk").unwrap();
        let archived = encode_ies_archive(&ct256);
        let decoded = parse_ies_archive(&archived).unwrap();
        assert_eq!(decoded, ct256);
        assert_eq!(
            ies_decrypt_p256(&sk256, &decoded, b"octagon-tlk").unwrap(),
            b"tlk-secret-256"
        );
        assert!(ies_decrypt_p256(&sk256, &decoded, b"wrong-info").is_err());

        // P-384
        let sk384 = [0x44u8; 48];
        let pk384 = crate::p384::public_from_scalar(&sk384);
        let ct384 = ies_encrypt_p384(&pk384, b"tlk-secret-384", b"octagon-p384").unwrap();
        let archived384 = encode_ies_archive(&ct384);
        let decoded384 = parse_ies_archive(&archived384).unwrap();
        assert_eq!(
            ies_decrypt_p384(&sk384, &decoded384, b"octagon-p384").unwrap(),
            b"tlk-secret-384"
        );
    }
}

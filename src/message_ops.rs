//! iMessage wire payloads for edits, unsends, group management, tapbacks,
//! typing indicators, rich text / iOS 18 text effects, expressive effects,
//! MMCS attachment XML, URL previews, and extension balloons (`src/message_ops.rs`).

use crate::error::{IMessageError, Result};
use crate::messages::{gzip_compress, gzip_decompress, write_bplist, BValue};
use crate::nsarchive::{expand_root, NsKeyedArchiveBuilder};

/// Strip `mailto:` or `tel:` URI scheme for `c = 190` group management `sp`/`tp` lists.
pub fn strip_uri_scheme(uri: &str) -> &str {
    uri.strip_prefix("mailto:")
        .or_else(|| uri.strip_prefix("tel:"))
        .unwrap_or(uri)
}

fn decode_plist_dict(bytes: &[u8], context: &str) -> Result<plist::Dictionary> {
    let raw = if bytes.starts_with(&[0x1f, 0x8b]) {
        gzip_decompress(bytes)?
    } else {
        bytes.to_vec()
    };
    let val: plist::Value = plist::from_bytes(&raw)
        .map_err(|e| IMessageError::Plist(format!("{context}: {e}")))?;
    val.into_dictionary()
        .ok_or_else(|| IMessageError::Plist(format!("{context}: root is not a dictionary")))
}

// ---------------------------------------------------------------------------
// Edit & Unsend (c = 118)
// ---------------------------------------------------------------------------

/// Message edit payload (`c = 118`, `et = 1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditPayload {
    pub target_guid: String,
    pub new_text: String,
    pub new_html: Option<String>,
    pub part_index: u64,
}

/// Message retraction / unsend payload (`c = 118`, `et = 2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsendPayload {
    pub target_guid: String,
    pub part_index: u64,
}

/// Unified parsed `c = 118` command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditOrUnsend {
    Edit(EditPayload),
    Unsend(UnsendPayload),
}

/// Build an uncompressed `c = 118` edit inner bplist (`et = 1`).
pub fn build_edit(payload: &EditPayload) -> Result<Vec<u8>> {
    let mut entries = vec![
        ("emg".into(), BValue::str(&payload.target_guid)),
        ("epi".into(), BValue::UInt(payload.part_index)),
        ("et".into(), BValue::UInt(1)),
        ("t".into(), BValue::str(&payload.new_text)),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(html) = &payload.new_html {
        entries.push(("epb".into(), BValue::str(html)));
    }
    let raw = write_bplist(&BValue::Dict(entries));
    if payload.new_html.is_some() {
        Ok(raw)
    } else {
        gzip_compress(&raw)
    }
}

/// Parse a `c = 118` edit payload (`et = 1`).
pub fn parse_edit(bytes: &[u8]) -> Result<EditPayload> {
    match parse_edit_or_unsend(bytes)? {
        EditOrUnsend::Edit(e) => Ok(e),
        EditOrUnsend::Unsend(_) => Err(IMessageError::Plist(
            "expected edit (et=1), found unsend (et=2)".into(),
        )),
    }
}

/// Build a `c = 118` unsend/retract inner bplist (`et = 2`).
pub fn build_unsend(payload: &UnsendPayload) -> Result<Vec<u8>> {
    let raw = write_bplist(&BValue::Dict(vec![
        ("emg".into(), BValue::str(&payload.target_guid)),
        ("epi".into(), BValue::UInt(payload.part_index)),
        ("et".into(), BValue::UInt(2)),
        ("v".into(), BValue::str("1")),
    ]));
    gzip_compress(&raw)
}

/// Parse a `c = 118` unsend payload (`et = 2`).
pub fn parse_unsend(bytes: &[u8]) -> Result<UnsendPayload> {
    match parse_edit_or_unsend(bytes)? {
        EditOrUnsend::Unsend(u) => Ok(u),
        EditOrUnsend::Edit(_) => Err(IMessageError::Plist(
            "expected unsend (et=2), found edit (et=1)".into(),
        )),
    }
}

/// Parse a `c = 118` payload as either an edit (`et = 1`) or unsend (`et = 2`).
pub fn parse_edit_or_unsend(bytes: &[u8]) -> Result<EditOrUnsend> {
    let d = decode_plist_dict(bytes, "edit/unsend")?;
    let et = d
        .get("et")
        .and_then(plist::Value::as_unsigned_integer)
        .ok_or_else(|| IMessageError::Plist("c=118 missing 'et'".into()))?;
    let target_guid = d
        .get("emg")
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Plist("c=118 missing 'emg'".into()))?
        .to_owned();
    let part_index = d
        .get("epi")
        .and_then(plist::Value::as_unsigned_integer)
        .unwrap_or(0);
    match et {
        1 => {
            let new_text = d
                .get("t")
                .and_then(plist::Value::as_string)
                .unwrap_or_default()
                .to_owned();
            let new_html = d
                .get("epb")
                .and_then(plist::Value::as_string)
                .map(str::to_owned);
            Ok(EditOrUnsend::Edit(EditPayload {
                target_guid,
                new_text,
                new_html,
                part_index,
            }))
        }
        2 => Ok(EditOrUnsend::Unsend(UnsendPayload {
            target_guid,
            part_index,
        })),
        other => Err(IMessageError::Plist(format!(
            "c=118 unsupported edit type et={other}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Group Management (c = 190)
// ---------------------------------------------------------------------------

/// Group rename payload (`c = 190`, `type = "n"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenamePayload {
    pub new_name: String,
    pub old_name: Option<String>,
    pub participants: Vec<String>,
    pub sender_guid: Option<String>,
}

/// Group participant addition/removal payload (`c = 190`, `type = "p"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParticipantChange {
    pub new_participants: Vec<String>,
    pub source_participants: Vec<String>,
    pub group_version: u64,
    pub group_name: Option<String>,
    pub sender_guid: Option<String>,
}

/// Group photo update or clear payload (`c = 190`, `type = "gp"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupPhotoPayload {
    pub participants: Vec<String>,
    pub group_id: Option<String>,
    pub group_version: u64,
    pub photo: Option<AttachmentXml>,
}

/// Unified parsed `c = 190` group operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupOp {
    Rename(RenamePayload),
    Participants(ParticipantChange),
    Photo(GroupPhotoPayload),
}

/// Build a `c = 190` group rename payload (`type = "n"`).
pub fn build_rename(payload: &RenamePayload) -> Result<Vec<u8>> {
    let mut entries = vec![
        ("gv".into(), BValue::str("8")),
        ("nn".into(), BValue::str(&payload.new_name)),
        (
            "sp".into(),
            BValue::Array(
                payload
                    .participants
                    .iter()
                    .map(|p| BValue::str(strip_uri_scheme(p)))
                    .collect(),
            ),
        ),
        ("type".into(), BValue::str("n")),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(old) = &payload.old_name {
        entries.push(("old".into(), BValue::str(old)));
    }
    if let Some(gid) = &payload.sender_guid {
        entries.push(("gid".into(), BValue::str(gid)));
    }
    gzip_compress(&write_bplist(&BValue::Dict(entries)))
}

/// Parse a `c = 190` group rename payload.
pub fn parse_rename(bytes: &[u8]) -> Result<RenamePayload> {
    match parse_group_op(bytes)? {
        GroupOp::Rename(r) => Ok(r),
        _ => Err(IMessageError::Plist("expected group rename (type=n)".into())),
    }
}

/// Build a `c = 190` participant change payload (`type = "p"`).
pub fn build_participant_change(payload: &ParticipantChange) -> Result<Vec<u8>> {
    let mut entries = vec![
        ("gv".into(), BValue::str("8")),
        ("pv".into(), BValue::UInt(payload.group_version)),
        (
            "sp".into(),
            BValue::Array(
                payload
                    .source_participants
                    .iter()
                    .map(|p| BValue::str(strip_uri_scheme(p)))
                    .collect(),
            ),
        ),
        (
            "tp".into(),
            BValue::Array(
                payload
                    .new_participants
                    .iter()
                    .map(|p| BValue::str(strip_uri_scheme(p)))
                    .collect(),
            ),
        ),
        ("type".into(), BValue::str("p")),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(name) = &payload.group_name {
        entries.push(("n".into(), BValue::str(name)));
    }
    if let Some(gid) = &payload.sender_guid {
        entries.push(("gid".into(), BValue::str(gid)));
    }
    gzip_compress(&write_bplist(&BValue::Dict(entries)))
}

/// Parse a `c = 190` participant change payload.
pub fn parse_participant_change(bytes: &[u8]) -> Result<ParticipantChange> {
    match parse_group_op(bytes)? {
        GroupOp::Participants(p) => Ok(p),
        _ => Err(IMessageError::Plist(
            "expected participant change (type=p)".into(),
        )),
    }
}

/// Build a `c = 190` group photo payload (`type = "gp"`).
pub fn build_group_photo(payload: &GroupPhotoPayload) -> Result<Vec<u8>> {
    let mut entries = vec![
        ("gv".into(), BValue::str("8")),
        ("pv".into(), BValue::UInt(payload.group_version)),
        (
            "sp".into(),
            BValue::Array(
                payload
                    .participants
                    .iter()
                    .map(|p| BValue::str(strip_uri_scheme(p)))
                    .collect(),
            ),
        ),
        ("type".into(), BValue::str("gp")),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(gid) = &payload.group_id {
        entries.push(("gid".into(), BValue::str(gid)));
    }
    let has_xml = if let Some(photo) = &payload.photo {
        let xml = render_attachment_xml(std::slice::from_ref(photo), None);
        entries.push(("x".into(), BValue::str(&xml)));
        true
    } else {
        false
    };
    let raw = write_bplist(&BValue::Dict(entries));
    if has_xml {
        Ok(raw)
    } else {
        gzip_compress(&raw)
    }
}

/// Parse a `c = 190` group photo payload.
pub fn parse_group_photo(bytes: &[u8]) -> Result<GroupPhotoPayload> {
    match parse_group_op(bytes)? {
        GroupOp::Photo(p) => Ok(p),
        _ => Err(IMessageError::Plist("expected group photo (type=gp)".into())),
    }
}

/// Parse any `c = 190` group management command (`n`, `p`, `gp`).
pub fn parse_group_op(bytes: &[u8]) -> Result<GroupOp> {
    let d = decode_plist_dict(bytes, "group op")?;
    let ty = d
        .get("type")
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Plist("c=190 missing 'type'".into()))?;
    let read_str_arr = |k: &str| -> Vec<String> {
        d.get(k)
            .and_then(plist::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(plist::Value::as_string)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let get_s = |k: &str| d.get(k).and_then(plist::Value::as_string).map(str::to_owned);
    match ty {
        "n" => Ok(GroupOp::Rename(RenamePayload {
            new_name: get_s("nn").unwrap_or_default(),
            old_name: get_s("old"),
            participants: read_str_arr("sp"),
            sender_guid: get_s("gid"),
        })),
        "p" => Ok(GroupOp::Participants(ParticipantChange {
            new_participants: read_str_arr("tp"),
            source_participants: read_str_arr("sp"),
            group_version: d
                .get("pv")
                .and_then(plist::Value::as_unsigned_integer)
                .unwrap_or(0),
            group_name: get_s("n"),
            sender_guid: get_s("gid"),
        })),
        "gp" => {
            let photo = get_s("x")
                .map(|xml| parse_attachments_xml(&xml))
                .and_then(|mut v| if v.is_empty() { None } else { Some(v.remove(0)) });
            Ok(GroupOp::Photo(GroupPhotoPayload {
                participants: read_str_arr("sp"),
                group_id: get_s("gid"),
                group_version: d
                    .get("pv")
                    .and_then(plist::Value::as_unsigned_integer)
                    .unwrap_or(0),
                photo,
            }))
        }
        other => Err(IMessageError::Plist(format!(
            "c=190 unsupported group type '{other}'"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Tapback Reactions (c = 100, amt 2000..=2007 / 3000..=3007)
// ---------------------------------------------------------------------------

/// Tapback reaction kind (indices `0..=7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reaction {
    Heart,
    Like,
    Dislike,
    Laugh,
    Emphasize,
    Question,
    Emoji(String),
    Sticker,
}

impl Reaction {
    /// Construct a [`Reaction`] from Apple's tapback index (`0..=7`) and
    /// optional custom emoji string (required for index `6`).
    pub fn from_index(index: u64, emoji: Option<String>) -> Result<Self> {
        match index {
            0 => Ok(Self::Heart),
            1 => Ok(Self::Like),
            2 => Ok(Self::Dislike),
            3 => Ok(Self::Laugh),
            4 => Ok(Self::Emphasize),
            5 => Ok(Self::Question),
            6 => {
                let e = emoji.filter(|s| !s.is_empty()).ok_or_else(|| {
                    IMessageError::Protocol("emoji tapback (index 6) requires --emoji".into())
                })?;
                Ok(Self::Emoji(e))
            }
            7 => Ok(Self::Sticker),
            other => Err(IMessageError::Protocol(format!(
                "invalid tapback index {other} (expected 0..=7)"
            ))),
        }
    }

    /// Return the 0-based tapback index (`0..=7`).
    pub fn index(&self) -> u64 {
        match self {
            Self::Heart => 0,
            Self::Like => 1,
            Self::Dislike => 2,
            Self::Laugh => 3,
            Self::Emphasize => 4,
            Self::Question => 5,
            Self::Emoji(_) => 6,
            Self::Sticker => 7,
        }
    }

    /// Compute the wire `amt` integer (`2000..=2007` when `enable`, `3000..=3007` when removing).
    pub fn amt(&self, enable: bool) -> u64 {
        (if enable { 2000 } else { 3000 }) + self.index()
    }

    /// Parse a wire `amt` integer into `(Reaction, enable)`.
    pub fn from_amt(amt: u64, emoji: Option<String>) -> Result<(Self, bool)> {
        if (2000..=2007).contains(&amt) {
            Ok((Self::from_index(amt - 2000, emoji)?, true))
        } else if (3000..=3007).contains(&amt) {
            Ok((Self::from_index(amt - 3000, emoji)?, false))
        } else {
            Err(IMessageError::Plist(format!(
                "unsupported tapback amt={amt}"
            )))
        }
    }

    /// Return the custom emoji text when this reaction is [`Reaction::Emoji`].
    pub fn emoji(&self) -> Option<&str> {
        match self {
            Self::Emoji(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Tapback reaction message payload (`c = 100` with `amt`, `amk`, optional `ame`/`x`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReactionPayload {
    pub target_guid: String,
    pub target_part: Option<u64>,
    pub target_text: String,
    pub reaction: Reaction,
    pub enable: bool,
    pub participants: Vec<String>,
    pub after_guid: Option<String>,
    pub sender_guid: Option<String>,
    pub group_name: Option<String>,
    pub sticker_attachment: Option<AttachmentXml>,
}

/// Build an encoded tapback reaction inner payload.
pub fn build_reaction(payload: &ReactionPayload) -> Result<Vec<u8>> {
    let amk = match payload.target_part {
        Some(part) => format!("p:{part}/{}", payload.target_guid),
        None => format!("p:0/{}", payload.target_guid),
    };
    let quoted = if payload.target_text.is_empty() {
        "a message".to_string()
    } else {
        format!("\u{201C}{}\u{201D}", payload.target_text)
    };
    let fallback_text = if payload.enable {
        let action = match &payload.reaction {
            Reaction::Heart => "Loved".to_string(),
            Reaction::Like => "Liked".to_string(),
            Reaction::Dislike => "Disliked".to_string(),
            Reaction::Laugh => "Laughed at".to_string(),
            Reaction::Emphasize => "Emphasized".to_string(),
            Reaction::Question => "Questioned".to_string(),
            Reaction::Emoji(emoji) => format!("Reacted {emoji} to"),
            Reaction::Sticker => "Reacted with a sticker to".to_string(),
        };
        format!("{action} {quoted}")
    } else {
        let action = match &payload.reaction {
            Reaction::Heart => " heart".to_string(),
            Reaction::Like => " like".to_string(),
            Reaction::Dislike => " dislike".to_string(),
            Reaction::Laugh => " laugh".to_string(),
            Reaction::Emphasize => "n exclamation".to_string(),
            Reaction::Question => " question mark".to_string(),
            Reaction::Emoji(emoji) => format!(" {emoji}"),
            Reaction::Sticker => " sticker".to_string(),
        };
        format!("Removed a{action} from {quoted}")
    };
    let msi_bytes = write_bplist(&BValue::Dict(vec![
        ("amc".into(), BValue::UInt(1)),
        ("ams".into(), BValue::str(&payload.target_text)),
    ]));
    let amrln = if payload.target_part.is_some() {
        payload.target_text.encode_utf16().count() as u64
    } else {
        u64::MAX
    };
    let mut entries = vec![
        ("amk".into(), BValue::str(&amk)),
        ("amrlc".into(), BValue::UInt(0)),
        ("amrln".into(), BValue::UInt(amrln)),
        ("amt".into(), BValue::UInt(payload.reaction.amt(payload.enable))),
        ("gv".into(), BValue::str("8")),
        ("msi".into(), BValue::data(&msi_bytes)),
        (
            "p".into(),
            BValue::Array(payload.participants.iter().map(|p| BValue::str(p)).collect()),
        ),
        ("pv".into(), BValue::UInt(0)),
        ("t".into(), BValue::str(&fallback_text)),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(emoji) = payload.reaction.emoji() {
        entries.push(("ame".into(), BValue::str(emoji)));
    }
    if let Some(gid) = &payload.sender_guid {
        entries.push(("gid".into(), BValue::str(gid)));
    }
    if let Some(after) = &payload.after_guid {
        entries.push(("r".into(), BValue::str(after)));
    }
    if let Some(gn) = &payload.group_name {
        entries.push(("n".into(), BValue::str(gn)));
    }
    let has_xml = if let Some(att) = &payload.sticker_attachment {
        let xml = render_attachment_xml(std::slice::from_ref(att), None);
        entries.push(("x".into(), BValue::str(&xml)));
        true
    } else {
        false
    };
    let raw = write_bplist(&BValue::Dict(entries));
    if has_xml {
        Ok(raw)
    } else {
        gzip_compress(&raw)
    }
}

/// Parse a `c = 100` tapback reaction payload.
pub fn parse_reaction(bytes: &[u8]) -> Result<ReactionPayload> {
    let d = decode_plist_dict(bytes, "reaction")?;
    parse_reaction_dict(&d)
}

pub(crate) fn parse_reaction_dict(d: &plist::Dictionary) -> Result<ReactionPayload> {
    let amt = d
        .get("amt")
        .and_then(plist::Value::as_unsigned_integer)
        .ok_or_else(|| IMessageError::Plist("reaction missing amt".into()))?;
    let emoji = d
        .get("ame")
        .and_then(plist::Value::as_string)
        .map(str::to_owned);
    let (reaction, enable) = Reaction::from_amt(amt, emoji)?;
    let raw_amk = d
        .get("amk")
        .or_else(|| d.get("amg"))
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Plist("reaction missing amk".into()))?;
    let (target_part, target_guid) = parse_part_guid(raw_amk);
    let participants = d
        .get("p")
        .and_then(plist::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(plist::Value::as_string)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let sticker_attachment = d
        .get("x")
        .and_then(plist::Value::as_string)
        .map(parse_attachments_xml)
        .and_then(|mut v| if v.is_empty() { None } else { Some(v.remove(0)) });
    let msi_text = d
        .get("msi")
        .and_then(plist::Value::as_data)
        .and_then(|raw| decode_plist_dict(raw, "reaction msi").ok())
        .and_then(|m| {
            m.get("ams")
                .and_then(plist::Value::as_string)
                .map(str::to_owned)
        });
    let target_text = msi_text.unwrap_or_else(|| {
        d.get("t")
            .and_then(plist::Value::as_string)
            .unwrap_or_default()
            .to_owned()
    });
    Ok(ReactionPayload {
        target_guid,
        target_part,
        target_text,
        reaction,
        enable,
        participants,
        after_guid: d.get("r").and_then(plist::Value::as_string).map(str::to_owned),
        sender_guid: d
            .get("gid")
            .and_then(plist::Value::as_string)
            .map(str::to_owned),
        group_name: d.get("n").and_then(plist::Value::as_string).map(str::to_owned),
        sticker_attachment,
    })
}

/// Split an Apple part-prefixed GUID like `"p:0/UUID"` into `(Some(0), "UUID")`.
pub fn parse_part_guid(raw: &str) -> (Option<u64>, String) {
    if let Some(rest) = raw.strip_prefix("p:") {
        if let Some((idx_str, guid)) = rest.split_once('/') {
            if let Ok(idx) = idx_str.parse::<u64>() {
                return (Some(idx), guid.to_owned());
            }
        }
    }
    (None, raw.to_owned())
}

// ---------------------------------------------------------------------------
// Typing Indicator (c = 100)
// ---------------------------------------------------------------------------

/// Typing indicator payload (`is_typing = true` starts indicator, `false` cancels).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypingPayload {
    pub is_typing: bool,
    pub participants: Vec<String>,
    pub group_id: Option<String>,
    pub guid: Option<String>,
}

/// Build an encoded typing indicator inner payload.
pub fn build_typing(payload: &TypingPayload) -> Result<Vec<u8>> {
    let mut entries = vec![
        ("gv".into(), BValue::str("8")),
        (
            "p".into(),
            BValue::Array(payload.participants.iter().map(|p| BValue::str(p)).collect()),
        ),
        ("pv".into(), BValue::UInt(0)),
        ("typing".into(), BValue::Bool(payload.is_typing)),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(gid) = &payload.group_id {
        entries.push(("gid".into(), BValue::str(gid)));
    }
    if let Some(r) = &payload.guid {
        entries.push(("r".into(), BValue::str(r)));
    }
    gzip_compress(&write_bplist(&BValue::Dict(entries)))
}

/// Parse a typing indicator payload.
pub fn parse_typing(bytes: &[u8]) -> Result<TypingPayload> {
    let d = decode_plist_dict(bytes, "typing")?;
    parse_typing_dict(&d)
}

pub(crate) fn parse_typing_dict(d: &plist::Dictionary) -> Result<TypingPayload> {
    let is_typing = d
        .get("typing")
        .and_then(plist::Value::as_boolean)
        .ok_or_else(|| IMessageError::Plist("typing payload missing 'typing' flag".into()))?;
    let participants = d
        .get("p")
        .and_then(plist::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(plist::Value::as_string)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(TypingPayload {
        is_typing,
        participants,
        group_id: d
            .get("gid")
            .and_then(plist::Value::as_string)
            .map(str::to_owned),
        guid: d.get("r").and_then(plist::Value::as_string).map(str::to_owned),
    })
}

// ---------------------------------------------------------------------------
// Rich Text & iOS 18 Text Effects (ati) + Expressive Message Effects (iid)
// ---------------------------------------------------------------------------

/// iOS 18+ animated text effects (`__kIMTextEffectAttributeName`, IDs `1..=12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum TextEffect {
    ScaleRipple = 1,
    Stretch = 2,
    Squish = 3,
    Bounce = 4,
    Big = 5,
    Bloom = 6,
    Somersault = 7,
    ShakeVertical = 8,
    ShakeHorizontal = 9,
    Jitter = 10,
    Small = 11,
    Explode = 12,
}

impl TextEffect {
    /// Convert an Apple wire text-effect ID (`1..=12`) to a [`TextEffect`].
    pub fn from_id(id: u64) -> Option<Self> {
        match id {
            1 => Some(Self::ScaleRipple),
            2 => Some(Self::Stretch),
            3 => Some(Self::Squish),
            4 => Some(Self::Bounce),
            5 => Some(Self::Big),
            6 => Some(Self::Bloom),
            7 => Some(Self::Somersault),
            8 => Some(Self::ShakeVertical),
            9 => Some(Self::ShakeHorizontal),
            10 => Some(Self::Jitter),
            11 => Some(Self::Small),
            12 => Some(Self::Explode),
            _ => None,
        }
    }

    /// Parse a human-friendly effect name (case-insensitive, supporting kebab/snake/camel case).
    pub fn from_name(name: &str) -> Option<Self> {
        let norm: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match norm.as_str() {
            "1" | "scaleripple" | "ripple" => Some(Self::ScaleRipple),
            "2" | "stretch" => Some(Self::Stretch),
            "3" | "squish" => Some(Self::Squish),
            "4" | "bounce" => Some(Self::Bounce),
            "5" | "big" => Some(Self::Big),
            "6" | "bloom" => Some(Self::Bloom),
            "7" | "somersault" => Some(Self::Somersault),
            "8" | "shakevertical" | "nod" => Some(Self::ShakeVertical),
            "9" | "shakehorizontal" | "shake" => Some(Self::ShakeHorizontal),
            "10" | "jitter" => Some(Self::Jitter),
            "11" | "small" => Some(Self::Small),
            "12" | "explode" => Some(Self::Explode),
            _ => None,
        }
    }

    /// Wire numeric ID (`1..=12`).
    pub fn as_id(self) -> u64 {
        self as u64
    }

    /// Canonical lowercase kebab-case name.
    pub fn as_name(self) -> &'static str {
        match self {
            Self::ScaleRipple => "scale-ripple",
            Self::Stretch => "stretch",
            Self::Squish => "squish",
            Self::Bounce => "bounce",
            Self::Big => "big",
            Self::Bloom => "bloom",
            Self::Somersault => "somersault",
            Self::ShakeVertical => "shake-vertical",
            Self::ShakeHorizontal => "shake-horizontal",
            Self::Jitter => "jitter",
            Self::Small => "small",
            Self::Explode => "explode",
        }
    }
}

/// One styled text run inside a rich-text iMessage (`ati` attributed string).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RichTextRun {
    pub text: String,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strikethrough: bool,
    pub effect: Option<TextEffect>,
    pub mention_uri: Option<String>,
}

/// Build a gzipped `NSKeyedArchiver` `NSAttributedString` blob (`ati` key)
/// carrying rich-text formatting, mentions, and iOS 18 text effects.
pub fn build_ati_blob(runs: &[RichTextRun]) -> Result<Vec<u8>> {
    let full_text: String = runs.iter().map(|r| r.text.as_str()).collect();
    let mut b = NsKeyedArchiveBuilder::new();
    let str_uid = b.add_string(&full_text);

    let mut run_uids = Vec::with_capacity(runs.len());
    let mut attr_info = Vec::new();
    for (idx, run) in runs.iter().enumerate() {
        let mut entries = Vec::new();
        if run.bold {
            let k = b.add_string("__kIMTextBoldAttributeName");
            let v = b.add_value(BValue::UInt(1));
            entries.push((k, v));
        }
        if run.italic {
            let k = b.add_string("__kIMTextItalicAttributeName");
            let v = b.add_value(BValue::UInt(1));
            entries.push((k, v));
        }
        if run.underline {
            let k = b.add_string("__kIMTextUnderlineAttributeName");
            let v = b.add_value(BValue::UInt(1));
            entries.push((k, v));
        }
        if run.strikethrough {
            let k = b.add_string("__kIMTextStrikethroughAttributeName");
            let v = b.add_value(BValue::UInt(1));
            entries.push((k, v));
        }
        if let Some(fx) = run.effect {
            let k = b.add_string("__kIMTextEffectAttributeName");
            let v = b.add_value(BValue::UInt(fx.as_id()));
            entries.push((k, v));
        }
        if let Some(uri) = &run.mention_uri {
            let k = b.add_string("__kIMMentionConfirmedMention");
            let v = b.add_string(uri);
            entries.push((k, v));
        }
        run_uids.push(b.add_nsdict(entries));

        // NSAttributedString NSAttributeInfo: (utf16_len, run_index) varint pairs.
        let utf16_len = run.text.encode_utf16().count() as u64;
        write_varint(&mut attr_info, utf16_len);
        write_varint(&mut attr_info, idx as u64);
    }

    let attrs_uid = if run_uids.len() == 1 {
        run_uids[0]
    } else {
        b.add_nsarray(run_uids)
    };
    let info_uid = b.add_data(&attr_info);
    let cls = b.intern_class("NSAttributedString", &["NSObject"]);
    let mut fields = vec![
        ("NSString".into(), BValue::Uid(str_uid)),
        ("NSAttributes".into(), BValue::Uid(attrs_uid)),
    ];
    if runs.len() > 1 {
        fields.push(("NSAttributeInfo".into(), BValue::Uid(info_uid)));
    }
    let root = b.add_object(cls, fields);
    let bplist = b.finish(root);
    gzip_compress(&bplist)
}

/// Parse an `ati` rich-text blob (raw or gzipped `NSKeyedArchiver` `NSAttributedString`).
pub fn parse_ati_blob(bytes: &[u8]) -> Result<Vec<RichTextRun>> {
    let raw = if bytes.starts_with(&[0x1f, 0x8b]) {
        gzip_decompress(bytes)?
    } else {
        bytes.to_vec()
    };
    let expanded = expand_root(&raw)?;
    let d = expanded
        .as_dictionary()
        .ok_or_else(|| IMessageError::Plist("ati root not a dictionary".into()))?;
    let text = d
        .get("NSString")
        .and_then(plist::Value::as_string)
        .unwrap_or_default()
        .to_owned();

    let parse_attr_dict = |ad: &plist::Dictionary, span_text: String| -> RichTextRun {
        let flag = |k: &str| {
            ad.get(k)
                .and_then(|v| {
                    v.as_unsigned_integer()
                        .map(|n| n != 0)
                        .or_else(|| v.as_boolean())
                })
                .unwrap_or(false)
        };
        let effect = ad
            .get("__kIMTextEffectAttributeName")
            .and_then(plist::Value::as_unsigned_integer)
            .and_then(TextEffect::from_id);
        let mention_uri = ad
            .get("__kIMMentionConfirmedMention")
            .and_then(plist::Value::as_string)
            .map(str::to_owned);
        RichTextRun {
            text: span_text,
            bold: flag("__kIMTextBoldAttributeName"),
            italic: flag("__kIMTextItalicAttributeName"),
            underline: flag("__kIMTextUnderlineAttributeName"),
            strikethrough: flag("__kIMTextStrikethroughAttributeName"),
            effect,
            mention_uri,
        }
    };

    match d.get("NSAttributes") {
        Some(plist::Value::Dictionary(ad)) => Ok(vec![parse_attr_dict(ad, text)]),
        Some(plist::Value::Array(arr)) => {
            let utf16: Vec<u16> = text.encode_utf16().collect();
            let mut runs = Vec::new();
            if let Some(info) = d.get("NSAttributeInfo").and_then(plist::Value::as_data) {
                let mut pos = 0usize;
                let mut cursor = 0usize;
                while pos < info.len() && cursor <= utf16.len() {
                    let Ok(span_len) = read_varint(info, &mut pos) else {
                        break;
                    };
                    let Ok(attr_idx) = read_varint(info, &mut pos) else {
                        break;
                    };
                    let end = (cursor + span_len as usize).min(utf16.len());
                    let span = String::from_utf16_lossy(&utf16[cursor..end]);
                    cursor = end;
                    if let Some(ad) = arr.get(attr_idx as usize).and_then(plist::Value::as_dictionary) {
                        runs.push(parse_attr_dict(ad, span));
                    } else {
                        runs.push(RichTextRun {
                            text: span,
                            ..Default::default()
                        });
                    }
                }
            }
            if runs.is_empty() {
                if let Some(ad) = arr.first().and_then(plist::Value::as_dictionary) {
                    runs.push(parse_attr_dict(ad, text));
                } else {
                    runs.push(RichTextRun {
                        text,
                        ..Default::default()
                    });
                }
            }
            Ok(runs)
        }
        _ => Ok(vec![RichTextRun {
            text,
            ..Default::default()
        }]),
    }
}

/// Expressive bubble and full-screen message effects (`iid` field in `c = 100`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageEffect {
    Slam,
    Loud,
    Gentle,
    InvisibleInk,
    Echo,
    Spotlight,
    Balloons,
    Confetti,
    Love,
    Lasers,
    Fireworks,
    ShootingStar,
    Celebration,
    Custom(String),
}

impl MessageEffect {
    /// Exact Apple `iid` wire identifier.
    pub fn as_id(&self) -> &str {
        match self {
            Self::Slam => "com.apple.MobileSMS.expressivesend.impact",
            Self::Loud => "com.apple.MobileSMS.expressivesend.loud",
            Self::Gentle => "com.apple.MobileSMS.expressivesend.gentle",
            Self::InvisibleInk => "com.apple.MobileSMS.expressivesend.invisibleink",
            Self::Echo => "com.apple.messages.effect.CKEchoEffect",
            Self::Spotlight => "com.apple.messages.effect.CKSpotlightEffect",
            Self::Balloons => "com.apple.messages.effect.CKHappyBirthdayEffect",
            Self::Confetti => "com.apple.messages.effect.CKConfettiEffect",
            Self::Love => "com.apple.messages.effect.CKHeartEffect",
            Self::Lasers => "com.apple.messages.effect.CKLasersEffect",
            Self::Fireworks => "com.apple.messages.effect.CKFireworksEffect",
            Self::ShootingStar => "com.apple.messages.effect.CKShootingStarEffect",
            Self::Celebration => "com.apple.messages.effect.CKSparklesEffect",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// Classify an Apple `iid` wire identifier into a [`MessageEffect`].
    pub fn from_id(id: &str) -> Self {
        match id {
            "com.apple.MobileSMS.expressivesend.impact" => Self::Slam,
            "com.apple.MobileSMS.expressivesend.loud" => Self::Loud,
            "com.apple.MobileSMS.expressivesend.gentle" => Self::Gentle,
            "com.apple.MobileSMS.expressivesend.invisibleink" => Self::InvisibleInk,
            "com.apple.messages.effect.CKEchoEffect" => Self::Echo,
            "com.apple.messages.effect.CKSpotlightEffect" => Self::Spotlight,
            "com.apple.messages.effect.CKHappyBirthdayEffect" => Self::Balloons,
            "com.apple.messages.effect.CKConfettiEffect" => Self::Confetti,
            "com.apple.messages.effect.CKHeartEffect" => Self::Love,
            "com.apple.messages.effect.CKLasersEffect" => Self::Lasers,
            "com.apple.messages.effect.CKFireworksEffect" => Self::Fireworks,
            "com.apple.messages.effect.CKShootingStarEffect" => Self::ShootingStar,
            "com.apple.messages.effect.CKSparklesEffect" => Self::Celebration,
            other => Self::Custom(other.to_owned()),
        }
    }
}

// ---------------------------------------------------------------------------
// Attachment XML (<FILE .../>)
// ---------------------------------------------------------------------------

/// Parsed `<FILE .../>` attachment element inside a `c = 100` `x` HTML/XML payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttachmentXml {
    pub name: String,
    pub mmcs_url: String,
    pub mmcs_owner: String,
    pub signature: Vec<u8>,
    pub decryption_key: [u8; 32],
    pub file_size: u64,
    pub uti_type: Option<String>,
    pub mime_type: Option<String>,
    pub width: Option<u64>,
    pub height: Option<u64>,
    pub is_inline: bool,
    pub audio_transcription: Option<String>,
    pub iris: Option<String>,
    pub genmoji: Option<String>,
    pub sticker: Option<String>,
}

impl AttachmentXml {
    /// Construct a native Apple iMessage Audio Message `<FILE .../>` descriptor
    /// (`name = "Audio Message.caf"`, `uti-type = "com.apple.coreaudio-format"`,
    /// `mime-type = "audio/x-caf"`, no image dimensions, `is_inline = false`).
    pub fn audio_message(
        mmcs_url: String,
        mmcs_owner: String,
        signature: Vec<u8>,
        decryption_key: [u8; 32],
        file_size: u64,
    ) -> Self {
        Self {
            name: crate::messages::AUDIO_MESSAGE_FILENAME.to_owned(),
            mmcs_url,
            mmcs_owner,
            signature,
            decryption_key,
            file_size,
            uti_type: Some(crate::messages::AUDIO_MESSAGE_UTI.to_owned()),
            mime_type: Some(crate::messages::AUDIO_MESSAGE_MIME.to_owned()),
            width: None,
            height: None,
            is_inline: false,
            audio_transcription: None,
            iris: None,
            genmoji: None,
            sticker: None,
        }
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let max_end = (i + 16).min(bytes.len());
            if let Some(rel_semi) = bytes[i + 1..max_end].iter().position(|&b| b == b';') {
                let entity = &s[i + 1..i + 1 + rel_semi];
                let decoded = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                        u32::from_str_radix(&entity[2..], 16)
                            .ok()
                            .filter(|&cp| cp != 0)
                            .and_then(char::from_u32)
                    }
                    _ if entity.starts_with('#') => entity[1..]
                        .parse::<u32>()
                        .ok()
                        .filter(|&cp| cp != 0)
                        .and_then(char::from_u32),
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i = i + 1 + rel_semi + 1;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Render one or more [`AttachmentXml`] entries (plus optional caption text)
/// into Apple's `<html><body><FILE .../>...</body></html>` wire XML.
pub fn render_attachment_xml(attachments: &[AttachmentXml], caption: Option<&str>) -> String {
    let mut out = String::from("<html><body>");
    for att in attachments {
        out.push_str("<FILE");
        out.push_str(&format!(" name=\"{}\"", xml_escape(&att.name)));
        if let Some(w) = att.width {
            out.push_str(&format!(" width=\"{w}\""));
        }
        if let Some(h) = att.height {
            out.push_str(&format!(" height=\"{h}\""));
        }
        out.push_str(&format!(" datasize=\"{}\"", att.file_size));
        out.push_str(&format!(" file-size=\"{}\"", att.file_size));
        if let Some(uti) = &att.uti_type {
            out.push_str(&format!(" uti-type=\"{}\"", xml_escape(uti)));
        }
        if let Some(mime) = &att.mime_type {
            out.push_str(&format!(" mime-type=\"{}\"", xml_escape(mime)));
        }
        out.push_str(&format!(" mmcs-url=\"{}\"", xml_escape(&att.mmcs_url)));
        out.push_str(&format!(" mmcs-owner=\"{}\"", xml_escape(&att.mmcs_owner)));
        out.push_str(&format!(
            " mmcs-signature-hex=\"{}\"",
            hex::encode_upper(&att.signature)
        ));
        let mut key33 = [0u8; 33];
        key33[1..].copy_from_slice(&att.decryption_key);
        out.push_str(&format!(
            " decryption-key=\"{}\"",
            hex::encode_upper(key33)
        ));
        if att.is_inline {
            out.push_str(" inline-file=\"true\"");
        }
        if let Some(at) = &att.audio_transcription {
            out.push_str(&format!(" audio-transcription=\"{}\"", xml_escape(at)));
        }
        if let Some(iris) = &att.iris {
            out.push_str(&format!(" iris=\"{}\"", xml_escape(iris)));
        }
        if let Some(genmoji) = &att.genmoji {
            out.push_str(&format!(" emoji-image-id=\"{}\"", xml_escape(genmoji)));
        }
        if let Some(sticker) = &att.sticker {
            out.push_str(&format!(" sticker-hash=\"{}\"", xml_escape(sticker)));
        }
        out.push_str("/>");
    }
    if let Some(cap) = caption {
        if !cap.is_empty() {
            out.push_str(&xml_escape(cap));
        }
    }
    out.push_str("</body></html>");
    out
}

/// Locate the next `<FILE` tag (case-insensitive) followed by whitespace, `/`, or `>`.
fn find_file_tag_start(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 5 <= bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1..i + 5].eq_ignore_ascii_case(b"FILE")
        {
            let next = bytes.get(i + 5).copied();
            if next.is_none_or(|b| b.is_ascii_whitespace() || b == b'/' || b == b'>') {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Find the closing `>` of an XML tag, ignoring any `>` inside single- or double-quoted attributes.
fn find_tag_end_quote_aware(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => return Some(i),
                _ => {}
            },
        }
    }
    None
}

fn parse_u64_attr(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = trimmed.parse::<u64>() {
        return Some(v);
    }
    trimmed
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0 && *v <= u64::MAX as f64)
        .map(|v| v.round() as u64)
}

fn decode_hex_attr(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim();
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean.is_empty() {
        return None;
    }
    hex::decode(clean).ok()
}

/// Extract all `<FILE .../>` attachment elements from an iMessage `x` XML string.
pub fn parse_attachments_xml(xml: &str) -> Vec<AttachmentXml> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = find_file_tag_start(rest) {
        rest = &rest[start + 5..];
        let Some(end) = find_tag_end_quote_aware(rest) else {
            break;
        };
        let tag_body = rest[..end].trim_end().trim_end_matches('/').trim_end();
        rest = &rest[end + 1..];

        let attrs = parse_xml_attrs(tag_body);
        let get = |k: &str| attrs.get(k).cloned();
        let get_nonempty = |keys: &[&str]| {
            keys.iter()
                .find_map(|k| attrs.get(*k).filter(|v| !v.is_empty()).cloned())
        };
        let sig_bytes = get_nonempty(&["mmcs-signature-hex", "mmcs_signature_hex", "mmcs-signature"])
            .and_then(|s| decode_hex_attr(&s))
            .unwrap_or_default();
        let dec_key = get_nonempty(&["decryption-key", "decryption_key"])
            .and_then(|s| decode_hex_attr(&s))
            .and_then(|b| {
                if b.len() == 32 {
                    <[u8; 32]>::try_from(b.as_slice()).ok()
                } else if b.len() == 33 && b[0] == 0x00 {
                    <[u8; 32]>::try_from(&b[1..33]).ok()
                } else {
                    None
                }
            })
            .unwrap_or([0u8; 32]);

        let parsed_sizes: Vec<u64> = ["file-size", "file_size", "datasize"]
            .iter()
            .filter_map(|k| attrs.get(*k).and_then(|s| parse_u64_attr(s)))
            .collect();
        let file_size = parsed_sizes
            .iter()
            .copied()
            .find(|&n| n > 0)
            .or_else(|| parsed_sizes.first().copied())
            .unwrap_or(0);

        out.push(AttachmentXml {
            name: get("name")
                .or_else(|| get("filename"))
                .unwrap_or_default(),
            mmcs_url: get_nonempty(&["mmcs-url", "mmcs_url"]).unwrap_or_default(),
            mmcs_owner: get_nonempty(&["mmcs-owner", "mmcs_owner"]).unwrap_or_default(),
            signature: sig_bytes,
            decryption_key: dec_key,
            file_size,
            uti_type: get_nonempty(&["uti-type", "uti_type"]),
            mime_type: get_nonempty(&["mime-type", "mime_type"]),
            width: get("width").and_then(|s| parse_u64_attr(&s)),
            height: get("height").and_then(|s| parse_u64_attr(&s)),
            is_inline: get_nonempty(&["inline-file", "inline_file", "inline"])
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")),
            audio_transcription: get_nonempty(&["audio-transcription", "audio_transcription"]),
            iris: get_nonempty(&["iris"]),
            genmoji: get_nonempty(&["emoji-image-id", "emoji_image_id", "genmoji"]),
            sticker: get_nonempty(&[
                "sticker-hash",
                "sticker_hash",
                "sticker",
                "sticker-pack-guid",
            ]),
        });
    }
    out
}

fn parse_xml_attrs(s: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if key_start == i {
            i += 1;
            continue;
        }
        let key = s[key_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote == b'"' || quote == b'\'' {
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let val = xml_unescape(&s[val_start..i]);
            if i < bytes.len() {
                i += 1;
            }
            map.insert(key, val);
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                i += 1;
            }
            map.insert(key, xml_unescape(&s[val_start..i]));
        }
    }
    map
}

// ---------------------------------------------------------------------------
// Extension Balloons & URL Previews (LPLinkMetadata)
// ---------------------------------------------------------------------------

/// Metadata identifying an iMessage extension balloon provider (`bid`, `an`, `aid`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionApp {
    pub name: String,
    pub adam_id: Option<u64>,
    pub bundle_id: String,
}

/// Generic iMessage balloon message payload (`c = 100` with `bid` and `bp`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalloonPayload {
    pub app: ExtensionApp,
    pub text: String,
    pub xml: Option<String>,
    pub participants: Vec<String>,
    pub sender_guid: Option<String>,
    pub group_name: Option<String>,
    pub balloon_part: Option<Vec<u8>>,
}

impl BalloonPayload {
    /// Extract any `<FILE .../>` MMCS attachments embedded in this balloon's `x` XML payload.
    pub fn attachments(&self) -> Vec<AttachmentXml> {
        self.xml
            .as_deref()
            .map(parse_attachments_xml)
            .unwrap_or_default()
    }
}

/// Maximum embedded `LPLinkMetadata` preview image / icon size accepted (2 MiB).
const MAX_URL_PREVIEW_IMAGE_BYTES: usize = 2 * 1024 * 1024;

/// Rich URL preview balloon (`com.apple.messages.URLBalloonProvider` / `LPLinkMetadata`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlPreviewPayload {
    pub url: String,
    pub original_url: Option<String>,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub site_name: Option<String>,
    pub image_data: Option<Vec<u8>>,
    pub participants: Vec<String>,
    pub group_id: Option<String>,
    pub group_name: Option<String>,
}

/// Build an encoded `c = 100` balloon inner payload.
pub fn build_balloon(payload: &BalloonPayload) -> Result<Vec<u8>> {
    let mut entries = vec![
        ("an".into(), BValue::str(&payload.app.name)),
        ("bid".into(), BValue::str(&payload.app.bundle_id)),
        ("gv".into(), BValue::str("8")),
        (
            "p".into(),
            BValue::Array(payload.participants.iter().map(|p| BValue::str(p)).collect()),
        ),
        ("pv".into(), BValue::UInt(0)),
        ("t".into(), BValue::str(&payload.text)),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(aid) = payload.app.adam_id {
        entries.push(("aid".into(), BValue::UInt(aid)));
    }
    if let Some(bp) = &payload.balloon_part {
        entries.push(("bp".into(), BValue::data(bp)));
    }
    if let Some(gid) = &payload.sender_guid {
        entries.push(("gid".into(), BValue::str(gid)));
    }
    if let Some(gn) = &payload.group_name {
        entries.push(("n".into(), BValue::str(gn)));
    }
    if let Some(xml) = &payload.xml {
        entries.push(("x".into(), BValue::str(xml)));
    }
    let raw = write_bplist(&BValue::Dict(entries));
    if payload.xml.is_some() {
        Ok(raw)
    } else {
        gzip_compress(&raw)
    }
}

/// Parse a `c = 100` balloon inner payload.
pub fn parse_balloon(bytes: &[u8]) -> Result<BalloonPayload> {
    let d = decode_plist_dict(bytes, "balloon")?;
    parse_balloon_dict(&d)
}

pub(crate) fn parse_balloon_dict(d: &plist::Dictionary) -> Result<BalloonPayload> {
    let bundle_id = d
        .get("bid")
        .and_then(plist::Value::as_string)
        .ok_or_else(|| IMessageError::Plist("balloon missing 'bid'".into()))?
        .to_owned();
    let app = ExtensionApp {
        name: d
            .get("an")
            .and_then(plist::Value::as_string)
            .unwrap_or_default()
            .to_owned(),
        adam_id: d.get("aid").and_then(plist::Value::as_unsigned_integer),
        bundle_id,
    };
    let participants = d
        .get("p")
        .and_then(plist::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(plist::Value::as_string)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(BalloonPayload {
        app,
        text: d
            .get("t")
            .and_then(plist::Value::as_string)
            .unwrap_or_default()
            .to_owned(),
        xml: d.get("x").and_then(plist::Value::as_string).map(str::to_owned),
        participants,
        sender_guid: d
            .get("gid")
            .and_then(plist::Value::as_string)
            .map(str::to_owned),
        group_name: d.get("n").and_then(plist::Value::as_string).map(str::to_owned),
        balloon_part: d
            .get("bp")
            .and_then(plist::Value::as_data)
            .map(<[u8]>::to_vec),
    })
}

/// Build a `com.apple.messages.URLBalloonProvider` (`LPLinkMetadata`) balloon payload.
pub fn build_url_preview(payload: &UrlPreviewPayload) -> Result<Vec<u8>> {
    let mut b = NsKeyedArchiveBuilder::new();
    let url_uid = b.add_nsurl(&payload.url);
    let orig_uid = b.add_nsurl(payload.original_url.as_deref().unwrap_or(&payload.url));
    let mut fields = vec![
        ("URL".into(), BValue::Uid(url_uid)),
        ("originalURL".into(), BValue::Uid(orig_uid)),
        ("version".into(), BValue::UInt(1)),
    ];
    if let Some(title) = &payload.title {
        let u = b.add_string(title);
        fields.push(("title".into(), BValue::Uid(u)));
    }
    if let Some(summary) = &payload.summary {
        let u = b.add_string(summary);
        fields.push(("summary".into(), BValue::Uid(u)));
    }
    if let Some(site_name) = &payload.site_name {
        let u = b.add_string(site_name);
        fields.push(("siteName".into(), BValue::Uid(u)));
    }
    if let Some(img) = &payload.image_data {
        if !img.is_empty() && img.len() <= MAX_URL_PREVIEW_IMAGE_BYTES {
            let data_uid = b.add_data(img);
            let img_cls = b.intern_class("LPImage", &["NSObject"]);
            let img_uid = b.add_object(img_cls, vec![("data".into(), BValue::Uid(data_uid))]);
            fields.push(("image".into(), BValue::Uid(img_uid)));
        }
    }
    let cls = b.intern_class("LPLinkMetadata", &["NSObject"]);
    let root = b.add_object(cls, fields);
    let bp = gzip_compress(&b.finish(root))?;

    build_balloon(&BalloonPayload {
        app: ExtensionApp {
            name: "URL".into(),
            adam_id: None,
            bundle_id: "com.apple.messages.URLBalloonProvider".into(),
        },
        text: payload.url.clone(),
        xml: None,
        participants: payload.participants.clone(),
        sender_guid: payload.group_id.clone(),
        group_name: payload.group_name.clone(),
        balloon_part: Some(bp),
    })
}

/// Decode a `com.apple.messages.URLBalloonProvider` balloon into a [`UrlPreviewPayload`].
pub fn parse_url_preview(balloon: &BalloonPayload) -> Result<UrlPreviewPayload> {
    let bp = balloon
        .balloon_part
        .as_deref()
        .ok_or_else(|| IMessageError::Plist("URL preview balloon missing 'bp'".into()))?;
    let raw = if bp.starts_with(&[0x1f, 0x8b]) {
        gzip_decompress(bp)?
    } else {
        bp.to_vec()
    };
    let expanded = expand_root(&raw)?;
    let d = expanded
        .as_dictionary()
        .ok_or_else(|| IMessageError::Plist("LPLinkMetadata root not a dict".into()))?;
    let get_s = |k: &str| d.get(k).and_then(plist::Value::as_string).map(str::to_owned);
    let url = get_s("URL")
        .or_else(|| get_s("originalURL"))
        .unwrap_or_else(|| balloon.text.clone());
    let image_data = extract_lp_image_bytes(d);
    Ok(UrlPreviewPayload {
        url,
        original_url: get_s("originalURL"),
        title: get_s("title"),
        summary: get_s("summary"),
        site_name: get_s("siteName"),
        image_data,
        participants: balloon.participants.clone(),
        group_id: balloon.sender_guid.clone(),
        group_name: balloon.group_name.clone(),
    })
}

fn extract_lp_image_bytes(root: &plist::Dictionary) -> Option<Vec<u8>> {
    for key in ["image", "alternateImages", "icon", "icons"] {
        let Some(val) = root.get(key) else { continue };
        if let Some(bytes) = extract_image_bytes_from_lp_value(val) {
            if !bytes.is_empty() && bytes.len() <= MAX_URL_PREVIEW_IMAGE_BYTES {
                return Some(bytes);
            }
        }
    }
    None
}

fn extract_image_bytes_from_lp_value(val: &plist::Value) -> Option<Vec<u8>> {
    if let Some(b) = val.as_data() {
        return (!b.is_empty() && b.len() <= MAX_URL_PREVIEW_IMAGE_BYTES).then(|| b.to_vec());
    }
    if let Some(arr) = val.as_array() {
        for item in arr {
            if let Some(b) = extract_image_bytes_from_lp_value(item) {
                return Some(b);
            }
        }
    }
    if let Some(d) = val.as_dictionary() {
        for k in ["data", "NS.data", "_data", "imageData"] {
            if let Some(sub) = d.get(k) {
                if let Some(b) = extract_image_bytes_from_lp_value(sub) {
                    return Some(b);
                }
            }
        }
    }
    None
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            return;
        }
    }
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut out = 0u64;
    for i in 0..10 {
        let b = *data
            .get(*pos)
            .ok_or_else(|| IMessageError::Plist("ati truncated varint".into()))?;
        *pos += 1;
        out |= u64::from(b & 0x7f) << (i * 7);
        if b & 0x80 == 0 {
            return Ok(out);
        }
    }
    Err(IMessageError::Plist("ati varint overflow".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edit_and_unsend_roundtrip() {
        let edit = EditPayload {
            target_guid: "11111111-1111-4111-8111-111111111111".into(),
            new_text: "updated body".into(),
            new_html: None,
            part_index: 0,
        };
        let wire = build_edit(&edit).unwrap();
        assert_eq!(parse_edit(&wire).unwrap(), edit);

        let unsend = UnsendPayload {
            target_guid: "11111111-1111-4111-8111-111111111111".into(),
            part_index: 0,
        };
        let uwire = build_unsend(&unsend).unwrap();
        assert_eq!(parse_unsend(&uwire).unwrap(), unsend);
    }

    #[test]
    fn group_ops_strip_uri_scheme_and_roundtrip() {
        let ren = RenamePayload {
            new_name: "Engineering".into(),
            old_name: Some("Eng".into()),
            participants: vec![
                "mailto:alice@example.com".into(),
                "tel:+14085550199".into(),
            ],
            sender_guid: Some("GRP-1".into()),
        };
        let wire = build_rename(&ren).unwrap();
        let parsed = parse_rename(&wire).unwrap();
        assert_eq!(parsed.new_name, "Engineering");
        assert_eq!(parsed.old_name.as_deref(), Some("Eng"));
        assert_eq!(parsed.participants, vec!["alice@example.com", "+14085550199"]);

        let pc = ParticipantChange {
            new_participants: vec!["mailto:a@example.com".into(), "mailto:b@example.com".into()],
            source_participants: vec!["mailto:a@example.com".into()],
            group_version: 2,
            group_name: Some("Team".into()),
            sender_guid: Some("GRP-1".into()),
        };
        let pc_wire = build_participant_change(&pc).unwrap();
        let pc_parsed = parse_participant_change(&pc_wire).unwrap();
        assert_eq!(pc_parsed.group_version, 2);
        assert_eq!(pc_parsed.new_participants, vec!["a@example.com", "b@example.com"]);
        assert_eq!(pc_parsed.source_participants, vec!["a@example.com"]);
    }

    #[test]
    fn reactions_and_typing_roundtrip() {
        let rx = ReactionPayload {
            target_guid: "AAA-111".into(),
            target_part: Some(0),
            target_text: "hi".into(),
            reaction: Reaction::from_index(6, Some("🔥".into())).unwrap(),
            enable: true,
            participants: vec!["mailto:a@example.com".into()],
            after_guid: None,
            sender_guid: Some("GRP-1".into()),
            group_name: None,
            sticker_attachment: None,
        };
        assert_eq!(rx.reaction.amt(true), 2006);
        assert_eq!(rx.reaction.amt(false), 3006);
        let wire = build_reaction(&rx).unwrap();
        assert_eq!(parse_reaction(&wire).unwrap(), rx);

        let tp = TypingPayload {
            is_typing: true,
            participants: vec!["mailto:a@example.com".into()],
            group_id: Some("GRP-1".into()),
            guid: Some("TYPING-1".into()),
        };
        let t_wire = build_typing(&tp).unwrap();
        assert_eq!(parse_typing(&t_wire).unwrap(), tp);
    }

    #[test]
    fn rich_text_effects_and_message_effects() {
        for id in 1..=12 {
            let fx = TextEffect::from_id(id).unwrap();
            assert_eq!(fx.as_id(), id);
            assert_eq!(TextEffect::from_name(fx.as_name()), Some(fx));
        }
        assert_eq!(
            MessageEffect::from_id(MessageEffect::Confetti.as_id()),
            MessageEffect::Confetti
        );
        assert_eq!(
            MessageEffect::from_id(MessageEffect::InvisibleInk.as_id()),
            MessageEffect::InvisibleInk
        );

        let runs = vec![
            RichTextRun {
                text: "Boom ".into(),
                bold: true,
                effect: Some(TextEffect::Explode),
                ..Default::default()
            },
            RichTextRun {
                text: "@alice".into(),
                italic: true,
                mention_uri: Some("mailto:alice@example.com".into()),
                ..Default::default()
            },
        ];
        let ati = build_ati_blob(&runs).unwrap();
        assert_eq!(parse_ati_blob(&ati).unwrap(), runs);
    }

    #[test]
    fn attachment_xml_and_url_preview_roundtrip() {
        let att = AttachmentXml {
            name: "photo & test.png".into(),
            mmcs_url: "https://p42-content.icloud.com/asset".into(),
            mmcs_owner: "OWNER-1".into(),
            signature: vec![0x81, 0xaa, 0xbb, 0xcc],
            decryption_key: [0x55; 32],
            file_size: 12345,
            uti_type: Some("public.png".into()),
            mime_type: Some("image/png".into()),
            width: Some(800),
            height: Some(600),
            is_inline: true,
            ..Default::default()
        };
        let xml = render_attachment_xml(&[att.clone()], Some("Look!"));
        let parsed = parse_attachments_xml(&xml);
        assert_eq!(parsed, vec![att]);

        let preview = UrlPreviewPayload {
            url: "https://example.com/post".into(),
            original_url: Some("https://example.com/post".into()),
            title: Some("Example Post".into()),
            summary: Some("A short summary".into()),
            site_name: Some("Example".into()),
            image_data: Some(b"\x89PNG\r\n\x1a\npreview-thumb".to_vec()),
            participants: vec!["mailto:a@example.com".into()],
            group_id: Some("GRP-1".into()),
            group_name: None,
        };
        let wire = build_url_preview(&preview).unwrap();
        let balloon = parse_balloon(&wire).unwrap();
        assert_eq!(parse_url_preview(&balloon).unwrap(), preview);

        // Oversized (>2 MiB) LPImage is dropped cleanly rather than bloating memory
        let mut b = NsKeyedArchiveBuilder::new();
        let url_uid = b.add_nsurl("https://example.com/huge");
        let huge_uid = b.add_data(&vec![0xAAu8; MAX_URL_PREVIEW_IMAGE_BYTES + 1]);
        let img_cls = b.intern_class("LPImage", &["NSObject"]);
        let img_uid = b.add_object(img_cls, vec![("data".into(), BValue::Uid(huge_uid))]);
        let cls = b.intern_class("LPLinkMetadata", &["NSObject"]);
        let root = b.add_object(
            cls,
            vec![
                ("URL".into(), BValue::Uid(url_uid)),
                ("icon".into(), BValue::Uid(img_uid)),
            ],
        );
        let huge_balloon = BalloonPayload {
            app: ExtensionApp {
                name: "URL".into(),
                adam_id: None,
                bundle_id: "com.apple.messages.URLBalloonProvider".into(),
            },
            text: "https://example.com/huge".into(),
            xml: None,
            participants: vec![],
            sender_guid: None,
            group_name: None,
            balloon_part: Some(b.finish(root)),
        };
        let parsed_huge = parse_url_preview(&huge_balloon).unwrap();
        assert!(parsed_huge.image_data.is_none());
    }

    #[test]
    fn parse_attachments_xml_multi_attachment_quotes_entities_and_ios26_attrs() {
        let key1 = [0x11u8; 32];
        let mut key1_33 = [0u8; 33];
        key1_33[1..].copy_from_slice(&key1);
        let key2 = [0x22u8; 32];

        let xml = format!(
            concat!(
                "<HTML><BODY>",
                "<FILESET name=\"should-be-ignored\"/>",
                "<SPAN><FILE\n",
                "  name=\"Beach &amp; &quot;Sun&quot; &#39;26 > clip.mov\"\n",
                "  width=\"1920.0\"\n",
                "  height=\"1080\"\n",
                "  datasize=\"\"\n",
                "  file-size=\"8388608\"\n",
                "  mime-type=\"video/quicktime\"\n",
                "  uti-type=\"com.apple.quicktime-movie\"\n",
                "  mmcs-url=\"https://p42-content.icloud.com/v1/vid?a=1&amp;b=2\"\n",
                "  mmcs-owner=\"OWNER-1\"\n",
                "  mmcs-signature-hex=\"81AABBCC\"\n",
                "  decryption-key=\"{k1}\"\n",
                "  iris=\"yes\"\n",
                "  /></SPAN>",
                "<file name='voice.caf' datasize='44100' mime-type='audio/x-caf' ",
                "uti-type='com.apple.coreaudio-format' ",
                "mmcs-url='https://p42-content.icloud.com/v1/aud' mmcs-owner='OWNER-2' ",
                "mmcs-signature-hex='810102' decryption-key='{k2}' ",
                "audio_transcription='Don&#39;t forget &quot;milk&quot; &amp; bread' ",
                "sticker-hash='STK-99'></file>",
                "<SPAN><FILE name=\"genmoji.heic\" inline-file=\"1\" ",
                "audio-transcription=\"a &gt; b\" emoji-image-id=\"GENMOJI-1\" ",
                "mmcs-url=\"https://p42-content.icloud.com/v1/g\" mmcs-owner=\"OWNER-3\" ",
                "mmcs-signature-hex=\"81FF\" decryption-key=\"{k2}\" file-size=\"512\"/></SPAN>",
                "</BODY></HTML>"
            ),
            k1 = hex::encode_upper(key1_33),
            k2 = hex::encode_upper(key2),
        );

        let parsed = parse_attachments_xml(&xml);
        assert_eq!(parsed.len(), 3, "all 3 <FILE> attachments must parse without dropping any");

        assert_eq!(parsed[0].name, "Beach & \"Sun\" '26 > clip.mov");
        assert_eq!(parsed[0].width, Some(1920));
        assert_eq!(parsed[0].height, Some(1080));
        assert_eq!(parsed[0].file_size, 8_388_608);
        assert_eq!(parsed[0].mime_type.as_deref(), Some("video/quicktime"));
        assert_eq!(parsed[0].uti_type.as_deref(), Some("com.apple.quicktime-movie"));
        assert_eq!(parsed[0].mmcs_url, "https://p42-content.icloud.com/v1/vid?a=1&b=2");
        assert_eq!(parsed[0].mmcs_owner, "OWNER-1");
        assert_eq!(parsed[0].signature, vec![0x81, 0xaa, 0xbb, 0xcc]);
        assert_eq!(parsed[0].decryption_key, key1);
        assert_eq!(parsed[0].iris.as_deref(), Some("yes"));

        assert_eq!(parsed[1].name, "voice.caf");
        assert_eq!(parsed[1].file_size, 44_100);
        assert_eq!(parsed[1].mime_type.as_deref(), Some("audio/x-caf"));
        assert_eq!(parsed[1].uti_type.as_deref(), Some("com.apple.coreaudio-format"));
        assert_eq!(parsed[1].decryption_key, key2);
        assert_eq!(
            parsed[1].audio_transcription.as_deref(),
            Some("Don't forget \"milk\" & bread")
        );
        assert_eq!(parsed[1].sticker.as_deref(), Some("STK-99"));

        assert_eq!(parsed[2].name, "genmoji.heic");
        assert!(parsed[2].is_inline);
        assert_eq!(parsed[2].audio_transcription.as_deref(), Some("a > b"));
        assert_eq!(parsed[2].genmoji.as_deref(), Some("GENMOJI-1"));
        assert_eq!(parsed[2].file_size, 512);
    }
}

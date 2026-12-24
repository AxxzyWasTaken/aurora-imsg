//! Persistent local client store for conversations, deduplicated messages,
//! edit/unsend/reaction/receipt history, attachments, peer target caches,
//! per-zone CloudKit sync tokens, and E2E messaging ratchet state.
//!
//! # Security & Durability
//!
//! - The store directory is created with mode `0700` on Unix.
//! - State files are written atomically via `O_EXCL` (`create_new(true)`) temp
//!   files with mode `0600`, `sync_all`, and atomic rename so crashes never
//!   leave truncated or world-readable state.
//! - Temporary serialized buffers are zeroized after write/read.

use crate::error::{IMessageError, Result};
use crate::ids::IdsServerBag;
use crate::messages::{DeviceTarget, Messenger, PeerCapabilities, ReceivedEvent};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

const STORE_SCHEMA_VERSION: u32 = 1;
const STORE_FILENAME: &str = "store.json";

/// Attachment reference persisted on a [`StoredMessage`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAttachment {
    pub guid: String,
    pub filename: Option<String>,
    pub mime_type: Option<String>,
    pub uti: Option<String>,
    pub mmcs_url: Option<String>,
    pub mmcs_owner: Option<String>,
    pub size: Option<u64>,
    pub local_path: Option<String>,
    /// Hex-encoded MMCS file signature for live APNs attachments (persisted across restarts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mmcs_signature_hex: Option<String>,
    /// Hex-encoded 32-byte AES-256-CTR decryption key for live APNs attachments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decryption_key_hex: Option<String>,
    /// Whether the backing CloudKit `attachmentManateeZone` record carries an asset/package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_cloud_asset: Option<bool>,
}

impl StoredAttachment {
    /// Convert a wire [`crate::message_ops::AttachmentXml`] descriptor into a
    /// persisted [`StoredAttachment`], optionally attaching a cached `local_path`.
    pub fn from_attachment_xml(
        a: &crate::message_ops::AttachmentXml,
        local_path: Option<String>,
    ) -> Self {
        Self {
            guid: a.name.clone(),
            filename: (!a.name.is_empty()).then(|| a.name.clone()),
            mime_type: a.mime_type.clone(),
            uti: a.uti_type.clone(),
            mmcs_url: (!a.mmcs_url.is_empty()).then(|| a.mmcs_url.clone()),
            mmcs_owner: (!a.mmcs_owner.is_empty()).then(|| a.mmcs_owner.clone()),
            size: Some(a.file_size),
            local_path,
            mmcs_signature_hex: if a.signature.is_empty() {
                None
            } else {
                Some(hex::encode(&a.signature))
            },
            decryption_key_hex: if a.decryption_key == [0u8; 32] {
                None
            } else {
                Some(hex::encode(a.decryption_key))
            },
            has_cloud_asset: None,
        }
    }
}

/// Tapback reaction entry attached to a [`StoredMessage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredReaction {
    pub sender: Option<String>,
    pub reaction_label: String,
    pub part_index: u64,
    pub removed: bool,
    pub timestamp_ns: Option<u64>,
}

/// Edit history entry attached to a [`StoredMessage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEdit {
    pub text: String,
    pub part_index: u64,
    pub timestamp_ns: Option<u64>,
}

/// Deduplicated iMessage record persisted in [`LocalStore`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessage {
    pub guid: String,
    pub chat_id: String,
    pub sender: String,
    pub text: Option<String>,
    pub subject: Option<String>,
    pub timestamp_ns: Option<u64>,
    pub is_from_me: bool,
    pub verified: Option<bool>,
    pub reply_to_guid: Option<String>,
    pub effect_id: Option<String>,
    pub is_audio_message: bool,
    pub attachments: Vec<StoredAttachment>,
    pub reactions: Vec<StoredReaction>,
    pub edits: Vec<StoredEdit>,
    pub unsent: bool,
    pub delivered_by: Vec<String>,
    pub read_by: Vec<String>,
    pub played_by: Vec<String>,
    /// Optional iMessage balloon bundle ID (e.g. `com.apple.messages.URLBalloonProvider`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balloon_bundle_id: Option<String>,
    /// Optional base64-encoded balloon payload bplist (`LPLinkMetadata` / plugin payload).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balloon_payload_b64: Option<String>,
}

/// Conversation / chat thread state persisted in [`LocalStore`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredConversation {
    pub id: String,
    pub display_name: Option<String>,
    pub participants: Vec<String>,
    pub group_version: Option<u64>,
    pub group_photo_guid: Option<String>,
    pub last_message_ns: Option<u64>,
    pub unread_count: u64,
}

/// Serializable contact device metadata cached from IDS queries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPeerDevice {
    pub participant: String,
    pub push_token_hex: String,
    pub session_token_hex: String,
    pub supports_tetra: bool,
    pub supports_ngm: bool,
    pub capabilities: StoredCapabilities,
    pub linked_uris: Vec<String>,
    pub updated_at_s: u64,
}

/// Serializable copy of [`PeerCapabilities`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCapabilities {
    pub ngm_version: Option<u64>,
    pub ec_version: Option<u64>,
    pub kt_version: Option<u64>,
    pub supports_ack_v1: bool,
    pub supports_emoji_tapbacks: bool,
    pub supports_typing: bool,
    pub supports_certified_delivery: bool,
    pub supports_media_v2: bool,
    pub supports_balloons: bool,
    pub supports_send_later: bool,
}

impl From<&PeerCapabilities> for StoredCapabilities {
    fn from(c: &PeerCapabilities) -> Self {
        Self {
            ngm_version: c.ngm_version,
            ec_version: c.ec_version,
            kt_version: c.kt_version,
            supports_ack_v1: c.supports_ack_v1,
            supports_emoji_tapbacks: c.supports_emoji_tapbacks,
            supports_typing: c.supports_typing,
            supports_certified_delivery: c.supports_certified_delivery,
            supports_media_v2: c.supports_media_v2,
            supports_balloons: c.supports_balloons,
            supports_send_later: c.supports_send_later,
        }
    }
}

/// Serialized E2E messenger ratchet & counter snapshots.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessengerState {
    pub ec_counters: String,
    pub ec_recv_windows: String,
    pub tetra_sessions: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoreData {
    schema_version: u32,
    conversations: BTreeMap<String, StoredConversation>,
    messages: BTreeMap<String, StoredMessage>,
    /// Per-zone CloudKit sync tokens (zone name -> base64 token bytes).
    sync_tokens_b64: BTreeMap<String, String>,
    /// Cached peer devices keyed by participant URI.
    peer_devices: BTreeMap<String, Vec<StoredPeerDevice>>,
    /// Serialized NGM/Tetra ratchet state.
    messenger_state: Option<StoredMessengerState>,
    /// Cached IDS server bag.
    ids_bag: Option<IdsServerBag>,
    /// Registration renewal timestamps (unix seconds).
    registration_registered_at_s: Option<u64>,
    registration_renew_at_s: Option<u64>,
    /// Persistent conversation `group_id` UUIDs keyed by canonical sorted
    /// participant list so 1:1 and group threads stay unified across restarts.
    #[serde(default)]
    thread_group_ids: BTreeMap<String, String>,
    /// Indexed `attachmentManateeZone` metadata keyed by uppercase attachment GUID (`aguid`).
    #[serde(default)]
    cloud_attachments: BTreeMap<String, StoredAttachment>,
    /// Enrichment version for CloudKit message history (bumped when balloons/attachments/tapbacks added).
    #[serde(default)]
    cloud_enrichment_version: u32,
    /// CloudKit tapbacks that arrived before their target message (e.g. during
    /// `newestFirst=true` sync), keyed by uppercase target message GUID.
    #[serde(default)]
    pending_cloud_tapbacks: HashMap<String, Vec<StoredReaction>>,
    /// Legacy single-service IDS identity certificate DER (`com.apple.madrid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cert_der: Option<Vec<u8>>,
    /// Per-service issued IDS identity certificates keyed by service identifier
    /// (e.g. `com.apple.madrid`, `com.apple.private.alloy.facetime.multi`, `com.apple.ess`).
    #[serde(default)]
    service_certs: HashMap<String, Vec<u8>>,
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            conversations: BTreeMap::new(),
            messages: BTreeMap::new(),
            sync_tokens_b64: BTreeMap::new(),
            peer_devices: BTreeMap::new(),
            messenger_state: None,
            ids_bag: None,
            registration_registered_at_s: None,
            registration_renew_at_s: None,
            thread_group_ids: BTreeMap::new(),
            cloud_attachments: BTreeMap::new(),
            cloud_enrichment_version: 0,
            pending_cloud_tapbacks: HashMap::new(),
            cert_der: None,
            service_certs: HashMap::new(),
        }
    }
}

/// Persistent local store backed by an atomic `0600` JSON file inside a `0700`
/// state directory.
pub struct LocalStore {
    dir: PathBuf,
    data: StoreData,
    /// In-memory secondary index mapping `chat_id` -> list of uppercase message GUIDs
    /// so `messages_for_chat` is O(M_chat) instead of scanning all messages.
    chat_index: HashMap<String, Vec<String>>,
}

impl LocalStore {
    /// Resolve the default state directory: `LIVE_STATE_DIR`, else
    /// `$XDG_DATA_HOME/imsg`, else `$HOME/.local/share/imsg`. Never defaults
    /// to `/tmp`.
    pub fn default_state_dir() -> Result<PathBuf> {
        if let Ok(explicit) = std::env::var("LIVE_STATE_DIR") {
            if !explicit.trim().is_empty() {
                return Ok(PathBuf::from(explicit));
            }
        }
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                return Ok(PathBuf::from(xdg).join("imsg"));
            }
        }
        let home = std::env::var("HOME")
            .map_err(|_| IMessageError::Storage("HOME unset; set LIVE_STATE_DIR".into()))?;
        Ok(PathBuf::from(home).join(".local").join("share").join("imsg"))
    }

    /// Open (or initialize) a [`LocalStore`] in `dir`. Ensures `dir` exists
    /// with mode `0700` on Unix.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        ensure_dir_0700(&dir)?;
        let path = dir.join(STORE_FILENAME);
        let data = match std::fs::read_to_string(&path) {
            Ok(mut raw) => {
                let parsed: StoreData = serde_json::from_str(&raw)
                    .map_err(|e| IMessageError::Storage(format!("store decode: {e}")))?;
                zeroize::Zeroize::zeroize(&mut raw);
                parsed
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StoreData::default(),
            Err(e) => return Err(IMessageError::Storage(format!("store read: {e}"))),
        };
        let mut chat_index: HashMap<String, Vec<String>> = HashMap::new();
        for (guid, msg) in &data.messages {
            chat_index
                .entry(msg.chat_id.clone())
                .or_default()
                .push(guid.clone());
        }
        Ok(Self {
            dir,
            data,
            chat_index,
        })
    }

    /// Directory owning this store.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Persist all store state atomically (`0600` temp file + fsync + rename)
    /// using compact JSON encoding for fast writes on large message histories.
    pub fn save(&self) -> Result<()> {
        ensure_dir_0700(&self.dir)?;
        let mut bytes = serde_json::to_vec(&self.data)
            .map_err(|e| IMessageError::Storage(format!("store encode: {e}")))?;
        let res = write_atomic_0600(&self.dir.join(STORE_FILENAME), &bytes);
        zeroize::Zeroize::zeroize(&mut bytes);
        res
    }

    /// Insert or update a message (deduplicated by `guid`). Returns `true` if
    /// this was a new message GUID, `false` if it updated/deduplicated an
    /// existing one.
    pub fn upsert_message(&mut self, msg: StoredMessage) -> bool {
        self.upsert_message_with_options(msg, true)
    }

    /// Insert or update a message, controlling whether new incoming messages
    /// increment `unread_count` (`false` for historical CloudKit imports).
    pub fn upsert_message_with_options(&mut self, msg: StoredMessage, mark_unread: bool) -> bool {
        let guid = msg.guid.to_uppercase();
        let prev_chat_id = self.data.messages.get(&guid).map(|m| m.chat_id.clone());
        let is_new = prev_chat_id.is_none();
        let chat_id = msg.chat_id.clone();
        let ts = msg.timestamp_ns;
        let is_from_me = msg.is_from_me;
        let sender = msg.sender.clone();

        let conv = self
            .data
            .conversations
            .entry(chat_id.clone())
            .or_insert_with(|| StoredConversation {
                id: chat_id.clone(),
                ..Default::default()
            });
        if !is_from_me
            && !sender.is_empty()
            && !sender.chars().any(|c| c.is_control())
            && !conv
                .participants
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&sender))
        {
            conv.participants.push(sender);
        }
        if let Some(t) = ts {
            if conv.last_message_ns.map_or(true, |prev| t > prev) {
                conv.last_message_ns = Some(t);
            }
        }
        if mark_unread && is_new && !is_from_me {
            conv.unread_count = conv.unread_count.saturating_add(1);
        }
        let mut stored = msg;
        stored.guid = guid.clone();
        if let Some(pending) = self.data.pending_cloud_tapbacks.remove(&guid) {
            for r in pending {
                push_reaction_dedup(&mut stored.reactions, r);
            }
        }
        if let Some(old_cid) = prev_chat_id {
            if old_cid != chat_id {
                if let Some(list) = self.chat_index.get_mut(&old_cid) {
                    list.retain(|g| g != &guid);
                }
                let entry = self.chat_index.entry(chat_id).or_default();
                if !entry.iter().any(|g| g == &guid) {
                    entry.push(guid.clone());
                }
            }
        } else {
            self.chat_index
                .entry(chat_id)
                .or_default()
                .push(guid.clone());
        }
        self.data.messages.insert(guid, stored);
        is_new
    }

    /// Apply an incoming [`ReceivedEvent`] from [`Messenger::poll_messages`]
    /// into local conversation/message/receipt state. Returns `true` when the
    /// store mutated.
    pub fn apply_event(&mut self, event: &ReceivedEvent) -> bool {
        match event {
            ReceivedEvent::Message {
                msg,
                sender,
                verified,
                timestamp_ns,
                ..
            } => {
                let chat_id = if !msg.group_id.is_empty() && msg.participants.len() > 2 {
                    msg.group_id.clone()
                } else {
                    sender.clone()
                };
                let attachments = msg
                    .attachments
                    .iter()
                    .map(|a| StoredAttachment::from_attachment_xml(a, None))
                    .collect();
                let stored = StoredMessage {
                    guid: msg.id.to_uppercase(),
                    chat_id: chat_id.clone(),
                    sender: sender.clone(),
                    text: if msg.text.is_empty() {
                        None
                    } else {
                        Some(msg.text.clone())
                    },
                    subject: msg.subject.clone(),
                    timestamp_ns: *timestamp_ns,
                    is_from_me: false,
                    verified: *verified,
                    reply_to_guid: msg.reply_to_guid.clone(),
                    effect_id: msg.effect.clone(),
                    is_audio_message: msg.is_audio_message,
                    attachments,
                    balloon_bundle_id: msg.balloon_bundle_id.clone(),
                    balloon_payload_b64: msg
                        .balloon_payload
                        .as_ref()
                        .map(|b| base64::engine::general_purpose::STANDARD.encode(b)),
                    ..Default::default()
                };
                self.upsert_message(stored);
                if let Some(name) = &msg.group_name {
                    if let Some(conv) = self.data.conversations.get_mut(&chat_id) {
                        conv.display_name = Some(name.clone());
                    }
                }
                if msg.group_version > 0 {
                    if let Some(conv) = self.data.conversations.get_mut(&chat_id) {
                        conv.group_version = Some(msg.group_version);
                    }
                }
                true
            }
            ReceivedEvent::Reaction { payload, meta } => {
                let key = payload.target_guid.to_uppercase();
                if let Some(m) = self.data.messages.get_mut(&key) {
                    m.reactions.push(StoredReaction {
                        sender: meta.sender.clone(),
                        reaction_label: format!("{:?}", payload.reaction),
                        part_index: payload.target_part.unwrap_or(0),
                        removed: !payload.enable,
                        timestamp_ns: meta.timestamp_ns,
                    });
                    return true;
                }
                false
            }
            ReceivedEvent::Edit { payload, meta } => {
                let key = payload.target_guid.to_uppercase();
                if let Some(m) = self.data.messages.get_mut(&key) {
                    m.text = Some(payload.new_text.clone());
                    m.edits.push(StoredEdit {
                        text: payload.new_text.clone(),
                        part_index: payload.part_index,
                        timestamp_ns: meta.timestamp_ns,
                    });
                    return true;
                }
                false
            }
            ReceivedEvent::Unsend { payload, .. } => {
                let key = payload.target_guid.to_uppercase();
                if let Some(m) = self.data.messages.get_mut(&key) {
                    m.unsent = true;
                    m.text = None;
                    return true;
                }
                false
            }
            ReceivedEvent::Rename { payload, meta } => {
                let chat_id = payload
                    .sender_guid
                    .clone()
                    .or_else(|| meta.sender.as_deref().map(normalize_participant_uri))
                    .unwrap_or_else(|| "group".into());
                let conv = self
                    .data
                    .conversations
                    .entry(chat_id.clone())
                    .or_insert_with(|| StoredConversation {
                        id: chat_id,
                        ..Default::default()
                    });
                conv.display_name = Some(payload.new_name.clone());
                if !payload.participants.is_empty() {
                    conv.participants = normalize_participant_uris(&payload.participants);
                }
                true
            }
            ReceivedEvent::Participants { payload, meta } => {
                let chat_id = payload
                    .sender_guid
                    .clone()
                    .or_else(|| meta.sender.as_deref().map(normalize_participant_uri))
                    .unwrap_or_else(|| "group".into());
                let conv = self
                    .data
                    .conversations
                    .entry(chat_id.clone())
                    .or_insert_with(|| StoredConversation {
                        id: chat_id,
                        ..Default::default()
                    });
                conv.participants = normalize_participant_uris(&payload.new_participants);
                conv.group_version = Some(payload.group_version);
                if let Some(name) = &payload.group_name {
                    conv.display_name = Some(name.clone());
                }
                true
            }
            ReceivedEvent::GroupPhoto { payload, meta } => {
                let chat_id = payload
                    .group_id
                    .clone()
                    .or_else(|| meta.sender.as_deref().map(normalize_participant_uri))
                    .unwrap_or_else(|| "group".into());
                let conv = self
                    .data
                    .conversations
                    .entry(chat_id.clone())
                    .or_insert_with(|| StoredConversation {
                        id: chat_id,
                        ..Default::default()
                    });
                conv.group_photo_guid = payload.photo.as_ref().map(|p| p.name.clone());
                conv.group_version = Some(payload.group_version);
                true
            }
            ReceivedEvent::Delivered { uuid, sender, .. } => {
                if let Some(u) = uuid {
                    if let Some(m) = self.data.messages.get_mut(&u.to_uppercase()) {
                        let who = sender.clone().unwrap_or_else(|| "peer".into());
                        if !m.delivered_by.contains(&who) {
                            m.delivered_by.push(who);
                        }
                        return true;
                    }
                }
                false
            }
            ReceivedEvent::Read { uuid, sender, .. } => {
                if let Some(u) = uuid {
                    if let Some(m) = self.data.messages.get_mut(&u.to_uppercase()) {
                        let who = sender.clone().unwrap_or_else(|| "peer".into());
                        if !m.read_by.contains(&who) {
                            m.read_by.push(who);
                        }
                        return true;
                    }
                }
                false
            }
            ReceivedEvent::Balloon { payload, meta } => {
                let Some(uuid) = meta.uuid.as_ref().filter(|u| !u.trim().is_empty()) else {
                    return false;
                };
                let sender = meta.sender.clone().unwrap_or_default();
                let chat_id = if payload.participants.len() > 2 {
                    payload
                        .sender_guid
                        .clone()
                        .filter(|g| !g.is_empty())
                        .unwrap_or_else(|| sender.clone())
                } else {
                    sender.clone()
                };
                let parsed_atts = payload.attachments();
                let attachments = parsed_atts
                    .iter()
                    .map(|a| StoredAttachment::from_attachment_xml(a, None))
                    .collect::<Vec<_>>();
                let text = if !attachments.is_empty() && payload.text.contains('\u{fffc}') {
                    let cleaned = payload.text.replace('\u{fffc}', "");
                    let trimmed = cleaned.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                } else if payload.text.is_empty() {
                    None
                } else {
                    Some(payload.text.clone())
                };
                let stored = StoredMessage {
                    guid: uuid.to_uppercase(),
                    chat_id: chat_id.clone(),
                    sender,
                    text,
                    timestamp_ns: meta.timestamp_ns,
                    is_from_me: false,
                    verified: meta.verified,
                    attachments,
                    balloon_bundle_id: Some(payload.app.bundle_id.clone()),
                    balloon_payload_b64: payload
                        .balloon_part
                        .as_ref()
                        .map(|b| base64::engine::general_purpose::STANDARD.encode(b)),
                    ..Default::default()
                };
                self.upsert_message(stored);
                if let Some(name) = &payload.group_name {
                    if let Some(conv) = self.data.conversations.get_mut(&chat_id) {
                        conv.display_name = Some(name.clone());
                    }
                }
                true
            }
            ReceivedEvent::Played { uuid, sender, .. } => {
                if let Some(u) = uuid {
                    let who = sender.as_deref().unwrap_or("peer");
                    return self.mark_played(u, who);
                }
                false
            }
            ReceivedEvent::DecodeError { .. } => false,
            _ => false,
        }
    }

    /// List all tracked conversations.
    pub fn conversations(&self) -> Vec<&StoredConversation> {
        self.data.conversations.values().collect()
    }

    /// Look up one tracked conversation by ID.
    pub fn get_conversation(&self, chat_id: &str) -> Option<&StoredConversation> {
        self.data.conversations.get(chat_id)
    }

    /// Insert or update conversation metadata (display name, participants, and
    /// optional group ID mapping) — used by `chatManateeZone` CloudKit sync.
    pub fn upsert_conversation_metadata(
        &mut self,
        chat_id: &str,
        display_name: Option<String>,
        participants: &[String],
        group_id: Option<&str>,
    ) {
        let conv = self
            .data
            .conversations
            .entry(chat_id.to_string())
            .or_insert_with(|| StoredConversation {
                id: chat_id.to_string(),
                ..Default::default()
            });
        if let Some(name) = display_name {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                conv.display_name = Some(trimmed.to_string());
            }
        }
        for p in participants {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !conv
                .participants
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trimmed))
            {
                conv.participants.push(trimmed.to_string());
            }
        }
        let all_parts = conv.participants.clone();
        if let Some(gid) = group_id {
            let trimmed_gid = gid.trim();
            if !trimmed_gid.is_empty() && !all_parts.is_empty() {
                self.set_group_id(&all_parts, trimmed_gid);
            }
        }
    }

    /// Look up one message by GUID (case-insensitive).
    pub fn get_message(&self, guid: &str) -> Option<&StoredMessage> {
        self.data.messages.get(&guid.to_uppercase())
    }

    /// Return all messages belonging to `chat_id`, ordered by timestamp then GUID.
    /// Uses the in-memory `chat_index` so lookup is O(M_chat) rather than scanning
    /// every message in the store.
    pub fn messages_for_chat(&self, chat_id: &str) -> Vec<&StoredMessage> {
        let Some(guids) = self.chat_index.get(chat_id) else {
            return Vec::new();
        };
        let mut list: Vec<&StoredMessage> = guids
            .iter()
            .filter_map(|g| self.data.messages.get(g))
            .collect();
        list.sort_by(|a, b| a.timestamp_ns.cmp(&b.timestamp_ns).then_with(|| a.guid.cmp(&b.guid)));
        list
    }

    /// Delete a conversation and all of its stored messages, updating `chat_index`.
    pub fn delete_conversation(&mut self, chat_id: &str) -> bool {
        let removed_conv = self.data.conversations.remove(chat_id).is_some();
        let removed_msgs = if let Some(guids) = self.chat_index.remove(chat_id) {
            let mut any = false;
            for g in guids {
                if self.data.messages.remove(&g).is_some() {
                    any = true;
                }
            }
            any
        } else {
            false
        };
        removed_conv || removed_msgs
    }

    /// Total stored message count.
    pub fn message_count(&self) -> usize {
        self.data.messages.len()
    }

    /// Mark a conversation read (resets `unread_count` to 0).
    pub fn mark_chat_read(&mut self, chat_id: &str) {
        if let Some(c) = self.data.conversations.get_mut(chat_id) {
            c.unread_count = 0;
        }
    }

    /// Record an outgoing Audio Message (`am = true`) in the local store with its
    /// uploaded [`crate::message_ops::AttachmentXml`] metadata and optional local
    /// `.caf` file path.
    ///
    /// Returns `true` if the message GUID was newly inserted.
    pub fn record_outgoing_audio_message(
        &mut self,
        guid: &str,
        chat_id: &str,
        sender: &str,
        att: &crate::message_ops::AttachmentXml,
        local_path: Option<&str>,
        timestamp_ns: Option<u64>,
    ) -> bool {
        let stored_att =
            StoredAttachment::from_attachment_xml(att, local_path.map(str::to_owned));
        let stored = StoredMessage {
            guid: guid.to_uppercase(),
            chat_id: chat_id.to_owned(),
            sender: sender.to_owned(),
            text: None,
            timestamp_ns,
            is_from_me: true,
            is_audio_message: true,
            attachments: vec![stored_att],
            ..Default::default()
        };
        self.upsert_message_with_options(stored, false)
    }

    /// Record that `guid` was played by `played_by` (either a remote peer via an
    /// incoming `c = 103` receipt or the local user when sending `c = 103`).
    ///
    /// Returns `true` if the message exists and `played_by` was newly added.
    pub fn mark_played(&mut self, guid: &str, played_by: &str) -> bool {
        let Some(m) = self.data.messages.get_mut(&guid.to_uppercase()) else {
            return false;
        };
        let who = if played_by.trim().is_empty() {
            "peer"
        } else {
            played_by
        };
        if m.played_by.iter().any(|existing| existing == who) {
            return false;
        }
        m.played_by.push(who.to_owned());
        true
    }

    /// Save a CloudKit zone continuation token.
    pub fn set_sync_token(&mut self, zone_name: &str, token: &[u8]) {
        let b64 = base64::engine::general_purpose::STANDARD.encode(token);
        self.data.sync_tokens_b64.insert(zone_name.to_string(), b64);
    }

    /// Load a previously saved CloudKit zone continuation token.
    pub fn sync_token(&self, zone_name: &str) -> Option<Vec<u8>> {
        self.data
            .sync_tokens_b64
            .get(zone_name)
            .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
    }

    /// Detect messages or participants polluted by the legacy `[0x32, 0x00]` -> `"2"`
    /// empty-string protobuf fallback so callers can trigger a clean CloudKit resync.
    pub fn has_corrupt_placeholder_senders(&self) -> bool {
        let is_bogus = |s: &str| {
            s == "2" || s == "2\0" || s.contains('\0')
        };
        self.data
            .conversations
            .values()
            .any(|c| c.participants.iter().any(|p| is_bogus(p)) || c.display_name.as_deref().is_some_and(is_bogus))
            || self
                .data
                .messages
                .values()
                .any(|m| is_bogus(&m.sender))
    }

    /// Reset CloudKit-synced messages, conversations, and zone tokens for a clean
    /// re-sync while preserving messenger ratchet state, IDS bags, peer caches,
    /// registration timestamps, and thread group IDs.
    pub fn reset_cloud_history_for_resync(&mut self) {
        self.data.conversations.clear();
        self.data.messages.clear();
        self.data.sync_tokens_b64.clear();
        self.data.cloud_attachments.clear();
        self.data.cloud_enrichment_version = 0;
        self.data.pending_cloud_tapbacks.clear();
        self.chat_index.clear();
    }

    /// Current CloudKit enrichment version stored on disk (`>= 2` includes
    /// `attachmentManateeZone` links, `URLBalloonProvider` previews, and tapbacks).
    pub fn cloud_enrichment_version(&self) -> u32 {
        self.data.cloud_enrichment_version
    }

    /// Update the CloudKit enrichment version persisted in `store.json`.
    pub fn set_cloud_enrichment_version(&mut self, ver: u32) {
        self.data.cloud_enrichment_version = ver;
    }

    /// Index an `attachmentManateeZone` record by its attachment GUID (`aguid`) so
    /// message records referencing that transfer GUID resolve filename, MIME type,
    /// size, and CloudKit download locator (`cloudkit:attachmentManateeZone:<record_name>`).
    ///
    /// Upgrades `has_cloud_asset` monotonically (`None` / `Some(false)` -> `Some(true)`)
    /// along with refreshed `mmcs_url` and metadata when iCloud quota-recovery uploads
    /// previously metadata-only records, without ever downgrading `Some(true)` back to
    /// `Some(false)`.
    pub fn upsert_cloud_attachment(&mut self, att: StoredAttachment) {
        let key = att.guid.trim().to_uppercase();
        if key.is_empty() {
            return;
        }
        // Also index stripped suffix if key has `at_N_` prefix (e.g. `at_0_<UUID>` -> `<UUID>`).
        let stripped = strip_attachment_part_prefix(&key).to_string();
        match self.data.cloud_attachments.get_mut(&key) {
            Some(existing) => {
                merge_cloud_attachment_index_entry(existing, &att);
            }
            None => {
                self.data.cloud_attachments.insert(key.clone(), att.clone());
            }
        }
        if stripped != key && !stripped.is_empty() {
            match self.data.cloud_attachments.get_mut(&stripped) {
                Some(existing) => {
                    merge_cloud_attachment_index_entry(existing, &att);
                }
                None => {
                    self.data.cloud_attachments.insert(stripped, att);
                }
            }
        }
    }

    /// Look up cached `attachmentManateeZone` metadata by attachment GUID.
    pub fn lookup_cloud_attachment(&self, guid: &str) -> Option<&StoredAttachment> {
        let key = guid.trim().to_uppercase();
        if let Some(a) = self.data.cloud_attachments.get(&key) {
            return Some(a);
        }
        let stripped = strip_attachment_part_prefix(&key);
        if stripped != key {
            return self.data.cloud_attachments.get(stripped);
        }
        None
    }

    /// Re-link every message against the `cloud_attachments` index — enriching existing
    /// placeholder attachments AND attaching `at_<part>_<MSG_GUID>` CloudKit records
    /// directly onto their owning messages (stripping stray `U+FFFC` glyphs).
    /// Returns the number of attachments linked or enriched.
    pub fn link_all_cloud_attachments(&mut self) -> usize {
        if self.data.cloud_attachments.is_empty() {
            return 0;
        }
        // Group distinct CloudKit attachment records by owning message GUID
        // (`at_0_<MSG_GUID>` -> `<MSG_GUID>`), preferring entries with `has_cloud_asset == Some(true)`.
        let mut by_msg_guid: HashMap<String, Vec<StoredAttachment>> = HashMap::new();
        for att in self.data.cloud_attachments.values() {
            let att_key = att.guid.trim().to_uppercase();
            if att_key.is_empty() {
                continue;
            }
            let owner_guid = strip_attachment_part_prefix(&att_key).to_string();
            if owner_guid.is_empty() {
                continue;
            }
            let list = by_msg_guid.entry(owner_guid).or_default();
            if let Some(existing) = list
                .iter_mut()
                .find(|e| e.guid.trim().eq_ignore_ascii_case(&att_key))
            {
                if existing.has_cloud_asset != Some(true) && att.has_cloud_asset == Some(true) {
                    *existing = att.clone();
                } else if existing.has_cloud_asset.is_none() && att.has_cloud_asset.is_some() {
                    existing.has_cloud_asset = att.has_cloud_asset;
                }
            } else {
                list.push(att.clone());
            }
        }
        for list in by_msg_guid.values_mut() {
            list.sort_by(|a, b| a.guid.cmp(&b.guid));
        }

        let index = &self.data.cloud_attachments;
        let mut enriched = 0usize;
        for msg in self.data.messages.values_mut() {
            for att in &mut msg.attachments {
                let key = att.guid.trim().to_uppercase();
                let found = index
                    .get(&key)
                    .or_else(|| index.get(strip_attachment_part_prefix(&key)));
                if let Some(meta) = found {
                    if upgrade_attachment_from_cloud(att, meta) {
                        enriched += 1;
                    }
                }
            }

            // Attach `at_<part>_<MSG_GUID>` CloudKit records directly onto their owning message,
            // upgrading already-linked entries when quota-recovery flips `has_cloud_asset` to `Some(true)`.
            let msg_key = msg.guid.trim().to_uppercase();
            if let Some(cloud_atts) = by_msg_guid.get(&msg_key) {
                for meta in cloud_atts {
                    let meta_key = meta.guid.trim().to_uppercase();
                    if let Some(existing) = msg.attachments.iter_mut().find(|existing| {
                        let ek = existing.guid.trim().to_uppercase();
                        ek == meta_key
                            || (cloud_atts.len() == 1
                                && strip_attachment_part_prefix(&ek) == msg_key)
                    }) {
                        if upgrade_attachment_from_cloud(existing, meta) {
                            enriched += 1;
                        }
                    } else {
                        msg.attachments.push(meta.clone());
                        enriched += 1;
                    }
                }
            }

            // Strip stray U+FFFC attachment replacement glyphs once real attachments are linked.
            if !msg.attachments.is_empty() {
                if let Some(ref text) = msg.text {
                    if text.contains('\u{fffc}') {
                        let cleaned = text.replace('\u{fffc}', "");
                        let trimmed = cleaned.trim();
                        msg.text = if trimmed.is_empty() {
                            None
                        } else {
                            Some(trimmed.to_string())
                        };
                    }
                }
            }
        }
        enriched
    }

    /// Attach a tapback reaction to `target_guid` (deduplicated). If the target
    /// message is not yet in the store, buffers it in `pending_cloud_tapbacks`
    /// so it attaches automatically when the target message arrives.
    /// Returns `true` if the reaction was newly recorded (not already present).
    pub fn add_reaction(&mut self, target_guid: &str, reaction: StoredReaction) -> bool {
        let target_key = target_guid.trim().to_uppercase();
        if target_key.is_empty() {
            return false;
        }
        if let Some(target) = self.data.messages.get_mut(&target_key) {
            push_reaction_dedup(&mut target.reactions, reaction)
        } else {
            let bucket = self
                .data
                .pending_cloud_tapbacks
                .entry(target_key)
                .or_default();
            push_reaction_dedup(bucket, reaction)
        }
    }

    /// Remove a message by GUID if present, keeping `chat_index` consistent.
    pub fn remove_message(&mut self, guid: &str) -> bool {
        let key = guid.trim().to_uppercase();
        if key.is_empty() {
            return false;
        }
        if let Some(removed_msg) = self.data.messages.remove(&key) {
            if let Some(list) = self.chat_index.get_mut(&removed_msg.chat_id) {
                list.retain(|g| g != &key);
            }
            return true;
        }
        false
    }

    /// Apply a CloudKit tapback (`associated_message_type` 2000..=2006 or 3000..=3006)
    /// directly onto the target message, removing any earlier standalone tapback copy.
    ///
    /// If the target message has not arrived yet (e.g. during `newestFirst=true` sync),
    /// the reaction is buffered in `pending_cloud_tapbacks` and attached automatically
    /// as soon as the target message is inserted.
    pub fn apply_cloud_tapback(
        &mut self,
        tapback_msg_guid: &str,
        target_guid: &str,
        sender: &str,
        reaction_label: &str,
        removed: bool,
        timestamp_ns: Option<u64>,
    ) {
        let tb_key = tapback_msg_guid.trim().to_uppercase();
        if !tb_key.is_empty() {
            if let Some(removed_msg) = self.data.messages.remove(&tb_key) {
                if let Some(list) = self.chat_index.get_mut(&removed_msg.chat_id) {
                    list.retain(|g| g != &tb_key);
                }
            }
        }
        let target_key = target_guid.trim().to_uppercase();
        if target_key.is_empty() {
            return;
        }
        let reaction = StoredReaction {
            sender: Some(sender.to_string()),
            reaction_label: reaction_label.to_string(),
            part_index: 0,
            removed,
            timestamp_ns,
        };
        if let Some(target) = self.data.messages.get_mut(&target_key) {
            push_reaction_dedup(&mut target.reactions, reaction);
        } else {
            let bucket = self
                .data
                .pending_cloud_tapbacks
                .entry(target_key)
                .or_default();
            push_reaction_dedup(bucket, reaction);
        }
    }

    /// Attach any buffered `pending_cloud_tapbacks` whose target message now
    /// exists in the store. Returns the number of reactions attached.
    pub fn resolve_pending_cloud_tapbacks(&mut self) -> usize {
        let resolved_keys: Vec<String> = self
            .data
            .pending_cloud_tapbacks
            .keys()
            .filter(|k| self.data.messages.contains_key(*k))
            .cloned()
            .collect();
        let mut attached = 0usize;
        for key in resolved_keys {
            if let Some(reactions) = self.data.pending_cloud_tapbacks.remove(&key) {
                if let Some(target) = self.data.messages.get_mut(&key) {
                    for r in reactions {
                        if push_reaction_dedup(&mut target.reactions, r) {
                            attached += 1;
                        }
                    }
                }
            }
        }
        attached
    }

    /// Apply a historical CloudKit `messageUpdateZone` edit onto a stored message.
    pub fn apply_cloud_edit(
        &mut self,
        target_guid: &str,
        new_text: &str,
        part_index: u64,
        timestamp_ns: Option<u64>,
    ) -> bool {
        let key = target_guid.trim().to_uppercase();
        let Some(m) = self.data.messages.get_mut(&key) else {
            return false;
        };
        m.text = Some(new_text.to_string());
        let already = m
            .edits
            .iter()
            .any(|e| e.text == new_text && e.part_index == part_index);
        if !already {
            m.edits.push(StoredEdit {
                text: new_text.to_string(),
                part_index,
                timestamp_ns,
            });
        }
        true
    }

    /// Apply a historical CloudKit `messageUpdateZone` retract/unsend onto a stored message.
    pub fn apply_cloud_unsend(&mut self, target_guid: &str) -> bool {
        let key = target_guid.trim().to_uppercase();
        let Some(m) = self.data.messages.get_mut(&key) else {
            return false;
        };
        m.unsent = true;
        m.text = None;
        true
    }

    /// Preserve existing reactions/edits/local attachment paths when re-upserting an
    /// existing message during CloudKit or local archive import so downloaded files,
    /// edit history, and tapbacks are never lost or duplicated.
    pub fn merge_cloud_message(&mut self, mut msg: StoredMessage) -> bool {
        let guid = msg.guid.to_uppercase();
        if let Some(existing) = self.data.messages.get(&guid) {
            msg.is_audio_message |= existing.is_audio_message;
            for who in &existing.delivered_by {
                if !msg.delivered_by.contains(who) {
                    msg.delivered_by.push(who.clone());
                }
            }
            for who in &existing.read_by {
                if !msg.read_by.contains(who) {
                    msg.read_by.push(who.clone());
                }
            }
            for who in &existing.played_by {
                if !msg.played_by.contains(who) {
                    msg.played_by.push(who.clone());
                }
            }
            if !existing.reactions.is_empty() {
                let mut merged = existing.reactions.clone();
                for r in msg.reactions {
                    push_reaction_dedup(&mut merged, r);
                }
                msg.reactions = merged;
            }
            if !existing.edits.is_empty() {
                let mut merged = existing.edits.clone();
                for e in msg.edits {
                    if !merged
                        .iter()
                        .any(|old| old.text == e.text && old.part_index == e.part_index)
                    {
                        merged.push(e);
                    }
                }
                msg.edits = merged;
            }
            for att in &mut msg.attachments {
                if let Some(old_att) = existing
                    .attachments
                    .iter()
                    .find(|a| a.guid.eq_ignore_ascii_case(&att.guid))
                {
                    let mut merged = old_att.clone();
                    upgrade_attachment_from_cloud(&mut merged, att);
                    // When both old and incoming carry a cloud asset, prefer incoming refreshed fields.
                    if old_att.has_cloud_asset == Some(true) && att.has_cloud_asset == Some(true) {
                        if att.mmcs_url.is_some() && merged.mmcs_signature_hex.is_none() {
                            merged.mmcs_url = att.mmcs_url.clone();
                        }
                        if att.filename.is_some() {
                            merged.filename = att.filename.clone();
                        }
                        if att.mime_type.is_some() {
                            merged.mime_type = att.mime_type.clone();
                        }
                        if att.uti.is_some() {
                            merged.uti = att.uti.clone();
                        }
                        if att.size.is_some_and(|s| s > 0) {
                            merged.size = att.size;
                        }
                    }
                    if merged.local_path.is_none() {
                        merged.local_path = att.local_path.clone();
                    }
                    if merged.mmcs_signature_hex.is_none() {
                        merged.mmcs_signature_hex = att.mmcs_signature_hex.clone();
                    }
                    if merged.decryption_key_hex.is_none() {
                        merged.decryption_key_hex = att.decryption_key_hex.clone();
                    }
                    *att = merged;
                }
            }
            for old_att in &existing.attachments {
                if !msg
                    .attachments
                    .iter()
                    .any(|a| a.guid.eq_ignore_ascii_case(&old_att.guid))
                {
                    msg.attachments.push(old_att.clone());
                }
            }
        }
        self.upsert_message_with_options(msg, false)
    }

    /// Cache resolved IDS device targets for a set of participants.
    pub fn cache_peer_targets(&mut self, targets: &[DeviceTarget], now_s: u64) {
        let mut by_uri: HashMap<String, Vec<StoredPeerDevice>> = HashMap::new();
        for t in targets {
            by_uri
                .entry(t.participant.clone())
                .or_default()
                .push(StoredPeerDevice {
                    participant: t.participant.clone(),
                    push_token_hex: hex::encode(&t.push_token),
                    session_token_hex: hex::encode(&t.session_token),
                    supports_tetra: t.tetra.is_some(),
                    supports_ngm: t.ngm.is_some(),
                    capabilities: StoredCapabilities::from(&t.capabilities),
                    linked_uris: t.linked_uris.clone(),
                    updated_at_s: now_s,
                });
        }
        for (uri, devs) in by_uri {
            self.data.peer_devices.insert(uri, devs);
        }
    }

    /// Return cached peer device summaries for `participant`.
    pub fn cached_peer_devices(&self, participant: &str) -> Option<&[StoredPeerDevice]> {
        self.data.peer_devices.get(participant).map(Vec::as_slice)
    }

    /// Snapshot NGM counters, replay windows, and Tetra sessions from `messenger`.
    pub fn snapshot_messenger(&mut self, messenger: &Messenger) -> Result<()> {
        let tetra_sessions = messenger.dump_tetra_sessions()?;
        self.data.messenger_state = Some(StoredMessengerState {
            ec_counters: messenger.dump_ec_counters(),
            ec_recv_windows: messenger.dump_ec_recv_windows(),
            tetra_sessions,
        });
        Ok(())
    }

    /// Restore previously snapshotted NGM/Tetra ratchet state into `messenger`.
    pub fn restore_messenger(&self, messenger: &mut Messenger) -> Result<bool> {
        let Some(state) = &self.data.messenger_state else {
            return Ok(false);
        };
        messenger.load_ec_counters(&state.ec_counters);
        messenger.load_ec_recv_windows(&state.ec_recv_windows)?;
        if !state.tetra_sessions.is_empty() {
            messenger.load_tetra_sessions(&state.tetra_sessions)?;
        }
        Ok(true)
    }

    /// Cache an `IdsServerBag`.
    pub fn set_ids_bag(&mut self, bag: IdsServerBag) {
        self.data.ids_bag = Some(bag);
    }

    /// Retrieve the cached `IdsServerBag`, if any.
    pub fn ids_bag(&self) -> Option<&IdsServerBag> {
        self.data.ids_bag.as_ref()
    }

    /// Record the IDS registration renewal schedule.
    pub fn set_registration_schedule(&mut self, registered_at_s: u64, renew_at_s: u64) {
        self.data.registration_registered_at_s = Some(registered_at_s);
        self.data.registration_renew_at_s = Some(renew_at_s);
    }

    /// Return `(registered_at_s, renew_at_s)` if persisted.
    pub fn registration_schedule(&self) -> Option<(u64, u64)> {
        Some((
            self.data.registration_registered_at_s?,
            self.data.registration_renew_at_s?,
        ))
    }

    /// Persist the primary (`com.apple.madrid`) IDS identity certificate DER.
    pub fn set_cert_der(&mut self, cert_der: Vec<u8>) {
        self.data
            .service_certs
            .insert(crate::ids::MADRID_SERVICE.to_owned(), cert_der.clone());
        self.data.cert_der = Some(cert_der);
    }

    /// Retrieve the primary (`com.apple.madrid`) IDS identity certificate DER,
    /// checking both the legacy `cert_der` field and `service_certs["com.apple.madrid"]`.
    pub fn cert_der(&self) -> Option<&[u8]> {
        self.data
            .cert_der
            .as_deref()
            .or_else(|| {
                self.data
                    .service_certs
                    .get(crate::ids::MADRID_SERVICE)
                    .map(Vec::as_slice)
            })
    }

    /// Persist an issued IDS identity certificate DER for a specific service
    /// (e.g. `com.apple.madrid`, `com.apple.private.alloy.facetime.multi`, `com.apple.ess`).
    pub fn set_service_cert(&mut self, service: impl Into<String>, cert_der: Vec<u8>) {
        let svc = service.into();
        if svc == crate::ids::MADRID_SERVICE {
            self.data.cert_der = Some(cert_der.clone());
        }
        self.data.service_certs.insert(svc, cert_der);
    }

    /// Merge a map of per-service IDS identity certificates into the store.
    pub fn set_service_certs(&mut self, certs: HashMap<String, Vec<u8>>) {
        for (svc, cert) in certs {
            self.set_service_cert(svc, cert);
        }
    }

    /// Retrieve the stored IDS identity certificate DER for `service`, falling back
    /// to legacy `cert_der` when `service == com.apple.madrid`.
    pub fn service_cert(&self, service: &str) -> Option<&[u8]> {
        self.data
            .service_certs
            .get(service)
            .map(Vec::as_slice)
            .or_else(|| {
                if service == crate::ids::MADRID_SERVICE {
                    self.data.cert_der.as_deref()
                } else {
                    None
                }
            })
    }

    /// Borrow all stored per-service IDS identity certificates.
    pub fn service_certs(&self) -> &HashMap<String, Vec<u8>> {
        &self.data.service_certs
    }

    /// Canonical thread key for a set of participant URIs (lowercased,
    /// deduplicated, sorted, comma-joined).
    pub fn thread_key(participants: &[String]) -> String {
        let mut norm: Vec<String> = participants
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        norm.sort();
        norm.dedup();
        norm.join(",")
    }

    /// Return the persistent `group_id` UUID for `participants`, minting and
    /// recording a new uppercase UUIDv4 if this thread has not been seen yet.
    pub fn get_or_create_group_id(&mut self, participants: &[String]) -> String {
        let key = Self::thread_key(participants);
        if let Some(existing) = self.data.thread_group_ids.get(&key) {
            return existing.clone();
        }
        let mut b = [0u8; 16];
        use rand::RngCore as _;
        rand::rngs::OsRng.fill_bytes(&mut b);
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        let uuid = format!(
            "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        );
        self.data.thread_group_ids.insert(key, uuid.clone());
        uuid
    }

    /// Explicitly associate a `group_id` UUID with a participant set.
    pub fn set_group_id(&mut self, participants: &[String], group_id: &str) {
        let key = Self::thread_key(participants);
        self.data
            .thread_group_ids
            .insert(key, group_id.to_string());
    }
}

/// Normalize a participant handle into canonical `tel:` / `mailto:` URI form.
pub fn normalize_participant_uri(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("tel:") {
        return format!("tel:{}", trimmed[4..].trim());
    }
    if lower.starts_with("mailto:") {
        return format!("mailto:{}", trimmed[7..].trim());
    }
    if trimmed.contains('@') {
        return format!("mailto:{trimmed}");
    }
    if trimmed.starts_with('+')
        || trimmed
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b' ' | b'-' | b'(' | b')' | b'.'))
    {
        let cleaned: String = trimmed
            .chars()
            .filter(|c| c.is_ascii_digit() || *c == '+')
            .collect();
        if !cleaned.is_empty() {
            return format!("tel:{cleaned}");
        }
    }
    trimmed.to_string()
}

fn normalize_participant_uris(list: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for raw in list {
        let norm = normalize_participant_uri(raw);
        if !norm.is_empty() && !out.iter().any(|p| p.eq_ignore_ascii_case(&norm)) {
            out.push(norm);
        }
    }
    out
}

fn push_reaction_dedup(list: &mut Vec<StoredReaction>, reaction: StoredReaction) -> bool {
    let already = list.iter().any(|r| {
        let same_sender = match (r.sender.as_deref(), reaction.sender.as_deref()) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            (None, None) => true,
            _ => false,
        };
        same_sender
            && r.reaction_label == reaction.reaction_label
            && r.removed == reaction.removed
            && r.part_index == reaction.part_index
    });
    if !already {
        list.push(reaction);
        true
    } else {
        false
    }
}

/// Merge an incoming `attachmentManateeZone` record into an existing index entry,
/// upgrading `has_cloud_asset` monotonically (`None`/`Some(false)` -> `Some(true)`)
/// and refreshing `mmcs_url` + metadata while never downgrading `Some(true)`.
fn merge_cloud_attachment_index_entry(
    existing: &mut StoredAttachment,
    incoming: &StoredAttachment,
) {
    let upgrading = existing.has_cloud_asset != Some(true) && incoming.has_cloud_asset == Some(true);
    let both_have_asset =
        existing.has_cloud_asset == Some(true) && incoming.has_cloud_asset == Some(true);
    let neither_has_asset =
        existing.has_cloud_asset != Some(true) && incoming.has_cloud_asset != Some(true);

    if upgrading || (existing.has_cloud_asset.is_none() && incoming.has_cloud_asset.is_some()) {
        existing.has_cloud_asset = incoming.has_cloud_asset;
    }

    let prefer_incoming = upgrading || both_have_asset || neither_has_asset;

    if incoming.mmcs_url.is_some() && (prefer_incoming || existing.mmcs_url.is_none()) {
        existing.mmcs_url = incoming.mmcs_url.clone();
    }
    if incoming.mmcs_owner.is_some() && (prefer_incoming || existing.mmcs_owner.is_none()) {
        existing.mmcs_owner = incoming.mmcs_owner.clone();
    }
    if incoming.filename.is_some() && (prefer_incoming || existing.filename.is_none()) {
        existing.filename = incoming.filename.clone();
    }
    if incoming.mime_type.is_some() && (prefer_incoming || existing.mime_type.is_none()) {
        existing.mime_type = incoming.mime_type.clone();
    }
    if incoming.uti.is_some() && (prefer_incoming || existing.uti.is_none()) {
        existing.uti = incoming.uti.clone();
    }
    if let Some(sz) = incoming.size {
        if existing.size.is_none()
            || (sz > 0 && (prefer_incoming || existing.size == Some(0)))
        {
            existing.size = Some(sz);
        }
    }
    if existing.local_path.is_none() && incoming.local_path.is_some() {
        existing.local_path = incoming.local_path.clone();
    }
    if existing.mmcs_signature_hex.is_none() && incoming.mmcs_signature_hex.is_some() {
        existing.mmcs_signature_hex = incoming.mmcs_signature_hex.clone();
    }
    if existing.decryption_key_hex.is_none() && incoming.decryption_key_hex.is_some() {
        existing.decryption_key_hex = incoming.decryption_key_hex.clone();
    }
}

/// Propagate `cloud_attachments` metadata onto a message's `StoredAttachment`,
/// upgrading `has_cloud_asset: None | Some(false) -> Some(true)` along with
/// updated `mmcs_url`, `filename`, `mime_type`, `uti`, and `size` while
/// preserving any existing `local_path` and live APNs MMCS descriptors.
fn upgrade_attachment_from_cloud(att: &mut StoredAttachment, meta: &StoredAttachment) -> bool {
    let mut changed = false;
    let upgrading_to_cloud_asset =
        att.has_cloud_asset != Some(true) && meta.has_cloud_asset == Some(true);
    let existing_has_live_mmcs = att.mmcs_signature_hex.is_some();

    if (att.has_cloud_asset.is_none() && meta.has_cloud_asset.is_some())
        || upgrading_to_cloud_asset
    {
        att.has_cloud_asset = meta.has_cloud_asset;
        changed = true;
    }

    if meta.filename.is_some()
        && (att.filename.is_none() || (upgrading_to_cloud_asset && att.filename != meta.filename))
    {
        att.filename = meta.filename.clone();
        changed = true;
    }
    if meta.mime_type.is_some()
        && (att.mime_type.is_none()
            || (upgrading_to_cloud_asset && att.mime_type != meta.mime_type))
    {
        att.mime_type = meta.mime_type.clone();
        changed = true;
    }
    if meta.uti.is_some()
        && (att.uti.is_none() || (upgrading_to_cloud_asset && att.uti != meta.uti))
    {
        att.uti = meta.uti.clone();
        changed = true;
    }
    if let Some(meta_size) = meta.size {
        let should_update_size = att.size.is_none()
            || (meta_size > 0
                && (att.size == Some(0)
                    || (upgrading_to_cloud_asset && att.size != Some(meta_size))));
        if should_update_size {
            att.size = Some(meta_size);
            changed = true;
        }
    }
    if meta.mmcs_url.is_some() {
        let can_replace_url = att.mmcs_url.is_none()
            || (upgrading_to_cloud_asset
                && !existing_has_live_mmcs
                && att.mmcs_url != meta.mmcs_url);
        if can_replace_url {
            att.mmcs_url = meta.mmcs_url.clone();
            changed = true;
        }
    }
    if att.mmcs_owner.is_none() && meta.mmcs_owner.is_some() {
        att.mmcs_owner = meta.mmcs_owner.clone();
        changed = true;
    }
    if att.local_path.is_none() && meta.local_path.is_some() {
        att.local_path = meta.local_path.clone();
        changed = true;
    }
    changed
}

/// Strip Apple's `at_N_` prefix from an attachment transfer GUID (`at_0_<UUID>` -> `<UUID>`).
fn strip_attachment_part_prefix(s: &str) -> &str {
    let up = s.trim();
    if let Some(rest) = up.strip_prefix("AT_").or_else(|| up.strip_prefix("at_")) {
        if let Some((_, uuid)) = rest.split_once('_') {
            return uuid;
        }
    }
    up
}

fn ensure_dir_0700(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        use std::os::unix::fs::PermissionsExt;
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| IMessageError::Storage(format!("create store dir: {e}")))?;
        }
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
            .map_err(|e| IMessageError::Storage(format!("create store dir: {e}")))?;
    }
    Ok(())
}

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use rand::RngCore;
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut suffix = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let tmp = path.with_extension(format!(
            "store-{}-{}.tmp",
            std::process::id(),
            hex::encode(suffix)
        ));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| IMessageError::Storage(format!("store open tmp: {e}")))?;
        file.write_all(bytes)
            .map_err(|e| IMessageError::Storage(format!("store write tmp: {e}")))?;
        file.sync_all()
            .map_err(|e| IMessageError::Storage(format!("store sync tmp: {e}")))?;
        std::fs::rename(&tmp, path)
            .map_err(|e| IMessageError::Storage(format!("store rename: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
            .map_err(|e| IMessageError::Storage(format!("store write: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message_ops::{EditPayload, Reaction, ReactionPayload, RenamePayload, UnsendPayload};
    use crate::messages::{EventMeta, IMMessage};

    #[test]
    fn store_persists_events_deduplicates_and_sets_0700_0600() {
        let dir = std::env::temp_dir().join(format!("imsg-localstore-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = LocalStore::open(&dir).unwrap();

        let msg = IMMessage::new_text(
            "hello",
            vec!["mailto:alice@example.com".into(), "mailto:bob@example.com".into()],
            "mailto:alice@example.com".into(),
        );
        let ev = ReceivedEvent::Message {
            msg: msg.clone(),
            sender: "mailto:alice@example.com".into(),
            verified: Some(true),
            wants_delivered: true,
            timestamp_ns: Some(450),
            target_uri: Some("tel:+14155550100".into()),
        };
        assert!(store.apply_event(&ev));
        // Re-applying same GUID deduplicates (message_count stays 1, unread stays 1)
        assert!(store.apply_event(&ev));
        assert_eq!(store.message_count(), 1);
        assert_eq!(store.conversations()[0].unread_count, 1);

        let meta = EventMeta {
            sender: Some("mailto:bob@example.com".into()),
            uuid: Some("22222222-2222-4222-8222-222222222222".into()),
            timestamp_ns: Some(500),
            verified: Some(true),
        };
        assert!(store.apply_event(&ReceivedEvent::Reaction {
            payload: ReactionPayload {
                target_guid: msg.id.clone(),
                target_part: Some(0),
                target_text: "hello".into(),
                reaction: Reaction::from_index(0, None).unwrap(),
                enable: true,
                participants: vec![],
                after_guid: None,
                sender_guid: None,
                group_name: None,
                sticker_attachment: None,
            },
            meta: meta.clone(),
        }));
        assert!(store.apply_event(&ReceivedEvent::Edit {
            payload: EditPayload {
                target_guid: msg.id.clone(),
                new_text: "hello edited".into(),
                new_html: None,
                part_index: 0,
            },
            meta: meta.clone(),
        }));
        assert!(store.apply_event(&ReceivedEvent::Read {
            uuid: Some(msg.id.clone()),
            sender: Some("mailto:bob@example.com".into()),
            timestamp_ns: Some(600),
        }));
        assert!(store.apply_event(&ReceivedEvent::Rename {
            payload: RenamePayload {
                new_name: "Team".into(),
                old_name: None,
                participants: vec![],
                sender_guid: Some("G1".into()),
            },
            meta: meta.clone(),
        }));

        store.set_sync_token("messageManateeZone", b"tok-123");
        store.set_registration_schedule(1000, 4600);
        store.save().unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dmode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let fmode = std::fs::metadata(dir.join(STORE_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dmode, 0o700);
            assert_eq!(fmode, 0o600);
        }

        let mut reloaded = LocalStore::open(&dir).unwrap();
        let m = reloaded.get_message(&msg.id).unwrap();
        assert_eq!(m.text.as_deref(), Some("hello edited"));
        assert_eq!(m.edits.len(), 1);
        assert_eq!(m.reactions.len(), 1);
        assert_eq!(m.read_by, vec!["mailto:bob@example.com"]);
        assert_eq!(
            reloaded.sync_token("messageManateeZone").as_deref(),
            Some(&b"tok-123"[..])
        );
        assert_eq!(reloaded.registration_schedule(), Some((1000, 4600)));

        // Unsend clears text and marks unsent
        assert!(reloaded.apply_event(&ReceivedEvent::Unsend {
            payload: UnsendPayload {
                target_guid: msg.id.clone(),
                part_index: 0,
            },
            meta,
        }));
        assert!(reloaded.get_message(&msg.id).unwrap().unsent);
        assert!(reloaded.get_message(&msg.id).unwrap().text.is_none());

        // Persistent group_id is order/case-insensitive and survives reload.
        let gid1 = reloaded.get_or_create_group_id(&[
            "mailto:Bob@Example.com".into(),
            "mailto:alice@example.com".into(),
        ]);
        let gid2 = reloaded.get_or_create_group_id(&[
            "mailto:alice@example.com".into(),
            "mailto:bob@example.com".into(),
        ]);
        assert_eq!(gid1, gid2);
        reloaded.save().unwrap();
        let mut reloaded2 = LocalStore::open(&dir).unwrap();
        assert_eq!(
            reloaded2.get_or_create_group_id(&[
                "mailto:bob@example.com".into(),
                "mailto:alice@example.com".into(),
            ]),
            gid1
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_tapbacks_chat_index_and_c190_uri_normalization() {
        use crate::message_ops::ParticipantChange;

        let dir = std::env::temp_dir().join(format!(
            "imsg-localstore-wave1-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = LocalStore::open(&dir).unwrap();

        // 1. Out-of-order CloudKit tapback arrives before target message
        store.apply_cloud_tapback(
            "TB-1",
            "MSG-TARGET-1",
            "tel:+14155550100",
            "Emoji(\"🔥\")",
            false,
            Some(200),
        );
        assert!(store.get_message("MSG-TARGET-1").is_none());

        // Now target message arrives -> buffered tapback attaches immediately!
        store.merge_cloud_message(StoredMessage {
            guid: "MSG-TARGET-1".into(),
            chat_id: "tel:+14155550100".into(),
            sender: "tel:+14155550100".into(),
            text: Some("hello".into()),
            timestamp_ns: Some(100),
            ..Default::default()
        });
        let target = store.get_message("MSG-TARGET-1").unwrap();
        assert_eq!(target.reactions.len(), 1);
        assert_eq!(target.reactions[0].reaction_label, "Emoji(\"🔥\")");

        // 2. chat_index serves messages_for_chat in O(M_chat) and survives save/open & delete_conversation
        store.merge_cloud_message(StoredMessage {
            guid: "MSG-OTHER-1".into(),
            chat_id: "mailto:other@example.com".into(),
            sender: "mailto:other@example.com".into(),
            text: Some("other".into()),
            timestamp_ns: Some(150),
            ..Default::default()
        });
        assert_eq!(store.messages_for_chat("tel:+14155550100").len(), 1);
        assert_eq!(store.messages_for_chat("mailto:other@example.com").len(), 1);

        // 3. c=190 group handlers normalize bare phone/email URIs
        let meta = EventMeta {
            sender: Some("+14155550100".into()),
            ..Default::default()
        };
        store.apply_event(&ReceivedEvent::Participants {
            payload: ParticipantChange {
                source_participants: vec![],
                new_participants: vec![
                    "+1 (415) 555-0100".into(),
                    "bob@example.com".into(),
                    "MAILTO:bob@example.com".into(),
                ],
                group_version: 2,
                sender_guid: Some("GRP-NORM".into()),
                group_name: Some("Friends".into()),
            },
            meta,
        });
        let grp = store.get_conversation("GRP-NORM").unwrap();
        assert_eq!(
            grp.participants,
            vec!["tel:+14155550100", "mailto:bob@example.com"]
        );

        // Save (compact JSON) and reload -> chat_index rebuilt
        store.save().unwrap();
        let raw = std::fs::read_to_string(dir.join(STORE_FILENAME)).unwrap();
        assert!(!raw.contains("\n  "), "store.json should be compact JSON");
        let mut reloaded = LocalStore::open(&dir).unwrap();
        assert_eq!(reloaded.messages_for_chat("tel:+14155550100").len(), 1);
        assert!(reloaded.delete_conversation("tel:+14155550100"));
        assert!(reloaded.messages_for_chat("tel:+14155550100").is_empty());
        assert_eq!(reloaded.message_count(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quota_recovery_upgrades_cloud_attachment_and_ignores_decode_error() {
        let dir = std::env::temp_dir().join(format!(
            "imsg-localstore-quota-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = LocalStore::open(&dir).unwrap();

        // DecodeError is cleanly ignored and does not mutate store.
        assert!(!store.apply_event(&ReceivedEvent::DecodeError {
            command: 100,
            outer_keys: vec!["c".into(), "sc".into()],
            error: "c=100 missing 'P'".into(),
        }));
        assert_eq!(store.message_count(), 0);

        // 1. Initial quota-exhausted sync: attachment record has has_cloud_asset = Some(false)
        //    and already populates mmcs_url with the metadata-only record locator.
        store.upsert_cloud_attachment(StoredAttachment {
            guid: "at_0_MSG-QUOTA-1".into(),
            filename: Some("clip.mov".into()),
            mime_type: None,
            uti: None,
            mmcs_url: Some("cloudkit:attachmentManateeZone:OLD-EMPTY-REC".into()),
            size: Some(0),
            has_cloud_asset: Some(false),
            ..Default::default()
        });
        store.merge_cloud_message(StoredMessage {
            guid: "MSG-QUOTA-1".into(),
            chat_id: "tel:+14155550100".into(),
            sender: "tel:+14155550100".into(),
            text: Some("\u{fffc}".into()),
            timestamp_ns: Some(1000),
            attachments: vec![StoredAttachment {
                guid: "at_0_MSG-QUOTA-1".into(),
                filename: Some("clip.mov".into()),
                mmcs_url: Some("cloudkit:attachmentManateeZone:OLD-EMPTY-REC".into()),
                size: Some(0),
                local_path: Some("/cache/local-clip.mov".into()),
                has_cloud_asset: Some(false),
                ..Default::default()
            }],
            ..Default::default()
        });
        store.link_all_cloud_attachments();
        let before = &store.get_message("MSG-QUOTA-1").unwrap().attachments[0];
        assert_eq!(before.has_cloud_asset, Some(false));
        assert_eq!(
            before.mmcs_url.as_deref(),
            Some("cloudkit:attachmentManateeZone:OLD-EMPTY-REC")
        );

        // 2. User upgrades iCloud storage -> incremental sync delivers updated record
        //    with has_cloud_asset = Some(true), refreshed mmcs_url, mime_type, uti, and size!
        store.upsert_cloud_attachment(StoredAttachment {
            guid: "at_0_MSG-QUOTA-1".into(),
            filename: Some("clip.mov".into()),
            mime_type: Some("video/quicktime".into()),
            uti: Some("com.apple.quicktime-movie".into()),
            mmcs_url: Some("cloudkit:attachmentManateeZone:NEW-UPLOADED-REC".into()),
            size: Some(9_876_543),
            has_cloud_asset: Some(true),
            ..Default::default()
        });
        let enriched = store.link_all_cloud_attachments();
        assert!(enriched >= 1, "link_all_cloud_attachments must propagate quota upgrade");

        let after = &store.get_message("MSG-QUOTA-1").unwrap().attachments[0];
        assert_eq!(after.has_cloud_asset, Some(true));
        assert_eq!(
            after.mmcs_url.as_deref(),
            Some("cloudkit:attachmentManateeZone:NEW-UPLOADED-REC")
        );
        assert_eq!(after.mime_type.as_deref(), Some("video/quicktime"));
        assert_eq!(after.uti.as_deref(), Some("com.apple.quicktime-movie"));
        assert_eq!(after.size, Some(9_876_543));
        assert_eq!(
            after.local_path.as_deref(),
            Some("/cache/local-clip.mov"),
            "existing local_path must be preserved"
        );

        // 3. Stale metadata-only record must NEVER downgrade Some(true) back to Some(false).
        store.upsert_cloud_attachment(StoredAttachment {
            guid: "at_0_MSG-QUOTA-1".into(),
            mmcs_url: Some("cloudkit:attachmentManateeZone:STALE-EMPTY".into()),
            has_cloud_asset: Some(false),
            ..Default::default()
        });
        assert_eq!(
            store.lookup_cloud_attachment("at_0_MSG-QUOTA-1").unwrap().has_cloud_asset,
            Some(true)
        );
        assert_eq!(
            store
                .lookup_cloud_attachment("MSG-QUOTA-1")
                .unwrap()
                .mmcs_url
                .as_deref(),
            Some("cloudkit:attachmentManateeZone:NEW-UPLOADED-REC")
        );

        // 4. merge_cloud_message upgrades Some(false) -> Some(true) while preserving local_path,
        //    and never downgrades Some(true) when a later message update has None/Some(false).
        store.merge_cloud_message(StoredMessage {
            guid: "MSG-QUOTA-2".into(),
            chat_id: "tel:+14155550100".into(),
            sender: "tel:+14155550100".into(),
            attachments: vec![StoredAttachment {
                guid: "AT_0_MSG-QUOTA-2".into(),
                mmcs_url: Some("cloudkit:attachmentManateeZone:Q2-OLD".into()),
                local_path: Some("/cache/q2.heic".into()),
                has_cloud_asset: Some(false),
                ..Default::default()
            }],
            ..Default::default()
        });
        store.merge_cloud_message(StoredMessage {
            guid: "MSG-QUOTA-2".into(),
            chat_id: "tel:+14155550100".into(),
            sender: "tel:+14155550100".into(),
            attachments: vec![StoredAttachment {
                guid: "AT_0_MSG-QUOTA-2".into(),
                filename: Some("photo.heic".into()),
                mmcs_url: Some("cloudkit:attachmentManateeZone:Q2-NEW".into()),
                size: Some(250_000),
                has_cloud_asset: Some(true),
                ..Default::default()
            }],
            ..Default::default()
        });
        let q2 = &store.get_message("MSG-QUOTA-2").unwrap().attachments[0];
        assert_eq!(q2.has_cloud_asset, Some(true));
        assert_eq!(
            q2.mmcs_url.as_deref(),
            Some("cloudkit:attachmentManateeZone:Q2-NEW")
        );
        assert_eq!(q2.local_path.as_deref(), Some("/cache/q2.heic"));
        assert_eq!(q2.size, Some(250_000));

        // Later message merge with has_cloud_asset: None preserves Some(true) and local_path.
        store.merge_cloud_message(StoredMessage {
            guid: "MSG-QUOTA-2".into(),
            chat_id: "tel:+14155550100".into(),
            sender: "tel:+14155550100".into(),
            attachments: vec![StoredAttachment {
                guid: "AT_0_MSG-QUOTA-2".into(),
                has_cloud_asset: None,
                ..Default::default()
            }],
            ..Default::default()
        });
        let q2_after = &store.get_message("MSG-QUOTA-2").unwrap().attachments[0];
        assert_eq!(q2_after.has_cloud_asset, Some(true));
        assert_eq!(
            q2_after.mmcs_url.as_deref(),
            Some("cloudkit:attachmentManateeZone:Q2-NEW")
        );
        assert_eq!(q2_after.local_path.as_deref(), Some("/cache/q2.heic"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn outgoing_audio_message_and_played_status_persist_and_survive_cloud_merge() {
        let dir = std::env::temp_dir().join(format!(
            "imsg-localstore-voice-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = LocalStore::open(&dir).unwrap();

        let att = crate::message_ops::AttachmentXml::audio_message(
            "https://p42-content.icloud.com/voice-1".into(),
            "OWNER-VOICE".into(),
            vec![0x81; 21],
            [0x55; 32],
            12_345,
        );
        let guid = "11111111-2222-4333-8444-555555555555";
        assert!(store.record_outgoing_audio_message(
            guid,
            "mailto:bob@example.com",
            "mailto:alice@example.com",
            &att,
            Some("/var/cache/voice/Audio Message.caf"),
            Some(1_700_000_000_000_000_000),
        ));

        let saved = store.get_message(guid).expect("outgoing voice stored");
        assert!(saved.is_from_me);
        assert!(saved.is_audio_message);
        assert_eq!(saved.text, None);
        assert_eq!(saved.attachments.len(), 1);
        assert_eq!(
            saved.attachments[0].filename.as_deref(),
            Some(crate::messages::AUDIO_MESSAGE_FILENAME)
        );
        assert_eq!(
            saved.attachments[0].mime_type.as_deref(),
            Some(crate::messages::AUDIO_MESSAGE_MIME)
        );
        assert_eq!(
            saved.attachments[0].uti.as_deref(),
            Some(crate::messages::AUDIO_MESSAGE_UTI)
        );
        assert_eq!(
            saved.attachments[0].local_path.as_deref(),
            Some("/var/cache/voice/Audio Message.caf")
        );
        assert_eq!(saved.attachments[0].size, Some(12_345));
        assert_eq!(
            saved.attachments[0].mmcs_signature_hex.as_deref(),
            Some(hex::encode([0x81u8; 21]).as_str())
        );
        assert_eq!(
            saved.attachments[0].decryption_key_hex.as_deref(),
            Some(hex::encode([0x55u8; 32]).as_str())
        );

        // Incoming c=103 Played receipt updates played_by once and deduplicates repeats.
        let played_ev = ReceivedEvent::Played {
            uuid: Some(guid.to_lowercase()),
            sender: Some("mailto:bob@example.com".into()),
            timestamp_ns: Some(1_700_000_005_000_000_000),
        };
        assert!(store.apply_event(&played_ev));
        assert!(!store.apply_event(&played_ev), "duplicate Played receipt must not re-mutate");
        assert_eq!(
            store.get_message(guid).unwrap().played_by,
            vec!["mailto:bob@example.com".to_string()]
        );

        // Direct mark_played records another participant or local playback cleanly.
        assert!(store.mark_played(guid, "mailto:carol@example.com"));
        assert!(!store.mark_played(guid, "mailto:carol@example.com"));
        assert!(!store.mark_played("NON-EXISTENT-GUID", "mailto:bob@example.com"));

        // Save, reload, and verify CloudKit merge preserves is_audio_message, local_path, and played_by.
        store.save().unwrap();
        let mut reloaded = LocalStore::open(&dir).unwrap();
        reloaded.merge_cloud_message(StoredMessage {
            guid: guid.to_string(),
            chat_id: "mailto:bob@example.com".into(),
            sender: "mailto:alice@example.com".into(),
            is_from_me: true,
            is_audio_message: false,
            attachments: vec![StoredAttachment {
                guid: crate::messages::AUDIO_MESSAGE_FILENAME.into(),
                filename: Some(crate::messages::AUDIO_MESSAGE_FILENAME.into()),
                size: Some(12_345),
                ..Default::default()
            }],
            ..Default::default()
        });
        let merged = reloaded.get_message(guid).unwrap();
        assert!(merged.is_audio_message, "cloud merge must preserve is_audio_message");
        assert_eq!(
            merged.played_by,
            vec![
                "mailto:bob@example.com".to_string(),
                "mailto:carol@example.com".to_string()
            ]
        );
        assert_eq!(
            merged.attachments[0].local_path.as_deref(),
            Some("/var/cache/voice/Audio Message.caf")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_certs_persist_and_backward_compat_legacy_store_json() {
        let mut suffix = [0u8; 6];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut suffix);
        let dir = std::env::temp_dir().join(format!("imsg-store-svccerts-{}", hex::encode(suffix)));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Legacy store.json lacking `cert_der` and `service_certs` must load cleanly.
        let legacy_json = r#"{
            "schema_version": 1,
            "conversations": {},
            "messages": {},
            "sync_tokens_b64": {},
            "peer_devices": {},
            "messenger_state": null,
            "ids_bag": null,
            "registration_registered_at_s": null,
            "registration_renew_at_s": null
        }"#;
        std::fs::write(dir.join(STORE_FILENAME), legacy_json).unwrap();
        let mut store = LocalStore::open(&dir).unwrap();
        assert!(store.cert_der().is_none());
        assert!(store.service_certs().is_empty());

        // 2. Persist per-service certs alongside legacy cert_der and reload.
        let mut certs = HashMap::new();
        certs.insert(crate::ids::MADRID_SERVICE.to_owned(), vec![1, 2, 3]);
        certs.insert(crate::ids::FACETIME_MULTI_SERVICE.to_owned(), vec![4, 5, 6]);
        certs.insert(crate::ids::FACETIME_ESS_SERVICE.to_owned(), vec![7, 8, 9]);
        store.set_service_certs(certs);
        store.save().unwrap();

        let reloaded = LocalStore::open(&dir).unwrap();
        assert_eq!(reloaded.cert_der(), Some(&[1, 2, 3][..]));
        assert_eq!(
            reloaded.service_cert(crate::ids::MADRID_SERVICE),
            Some(&[1, 2, 3][..])
        );
        assert_eq!(
            reloaded.service_cert(crate::ids::FACETIME_MULTI_SERVICE),
            Some(&[4, 5, 6][..])
        );
        assert_eq!(
            reloaded.service_cert(crate::ids::FACETIME_ESS_SERVICE),
            Some(&[7, 8, 9][..])
        );
        assert_eq!(reloaded.service_certs().len(), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

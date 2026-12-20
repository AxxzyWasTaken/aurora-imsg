//! Minimal library example: open a registered `imsg` state directory, send one
//! PQ3/Tetra iMessage with automatic `status=5032` retry, and wait 5 seconds
//! for delivery confirmation.
//!
//! Run after completing `imsg setup`:
//! ```bash
//! IMSG_HANDLE=mailto:me@example.com \
//!   cargo run --example send_message -- friend@example.com "Hello from Rust"
//! ```

use imsg::apns::{CourierLifecycle, PushIdentity, RsaPrivateKey};
use imsg::error::{IMessageError, Result};
use imsg::messages::{
    IdSigningKey, IdsMessageIdentity, IMMessage, Messenger, TOPIC_MADRID, TOPIC_PRIVATE_IDS,
};
use imsg::ngm::NgmIdentity;
use imsg::store::LocalStore;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

fn normalize(uri: &str) -> String {
    if uri.starts_with("mailto:") || uri.starts_with("tel:") {
        uri.to_owned()
    } else if uri.contains('@') {
        format!("mailto:{uri}")
    } else {
        format!("tel:{uri}")
    }
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let recipient = normalize(&args.next().ok_or_else(|| {
        IMessageError::Protocol("usage: send_message <recipient> <text>".into())
    })?);
    let text = args.next().ok_or_else(|| {
        IMessageError::Protocol("usage: send_message <recipient> <text>".into())
    })?;
    let self_handle = normalize(&std::env::var("IMSG_HANDLE").map_err(|_| {
        IMessageError::Auth("set IMSG_HANDLE=mailto:you@example.com".into())
    })?);
    let state_dir = match std::env::var("IMSG_STATE_DIR") {
        Ok(p) => PathBuf::from(p),
        Err(_) => LocalStore::default_state_dir()?,
    };

    let push = PushIdentity::load_json(&state_dir.join("push_identity.json"))?
        .ok_or_else(|| IMessageError::Apns("missing push_identity.json; run imsg setup".into()))?;
    let ids_cert = std::fs::read(state_dir.join("ids_cert.der"))?;
    let ids_key = RsaPrivateKey::from_pkcs1_der(&std::fs::read(state_dir.join("ids_key.der"))?)?;
    let msg_id = IdsMessageIdentity::from_der(
        &std::fs::read(state_dir.join("msg_ec.der"))?,
        &std::fs::read(state_dir.join("msg_rsa.der"))?,
    )?;

    let mut lifecycle = CourierLifecycle::new(push.cert_der, push.key, Some(push.token));
    lifecycle.set_topics(&[TOPIC_MADRID.into(), TOPIC_PRIVATE_IDS.into()]);
    let courier = lifecycle.connect()?;

    let mut store = LocalStore::open(&state_dir)?;
    let mut messenger = Messenger::new(courier, msg_id, self_handle.clone())?;
    if let Some(ngm) = NgmIdentity::load_json(&state_dir.join("ngm_identity.json"))? {
        messenger.set_ngm(ngm);
    }
    let _ = store.restore_messenger(&mut messenger);

    let signer = IdSigningKey::Rsa {
        key: &ids_key,
        cert_der: &ids_cert,
    };
    let uris = vec![recipient.clone(), self_handle.clone()];
    let msg = IMMessage::new_text(&text, uris.clone(), self_handle);
    messenger.send_with_5032_retry(&msg, &uris, &signer, Duration::from_secs(5))?;
    println!("sent guid={}", msg.id);

    for ev in messenger.poll_messages_with_signer(
        Duration::from_secs(5),
        &HashMap::new(),
        Some(&signer),
    )? {
        store.apply_event(&ev);
        println!("{ev:?}");
    }
    store.snapshot_messenger(&messenger)?;
    store.save()?;
    Ok(())
}

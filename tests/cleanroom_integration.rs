//! Clean-room end-to-end integration tests verifying cross-module wire contracts
//! across Auth, CSR, APNs packed transport, IDS BAA signing, NGM/PQ3/Pair crypto,
//! MMCS V1/V2 attachments, CloudKit PCS, and macOS-extracted Escrow Root CAs.

use imsg::apns::{
    build_connect_attrs, encode_subscribe_channels_packet, encode_unsubscribe_channels_packet,
    pack_decode_packet, pack_encode_with_cache, topic_hash, ChannelSubscription, PackedKey,
    PackedValue, RecvCache, RsaPrivateKey, SendCache, CMD_CONNECT, CMD_MESSAGE,
    DEFAULT_CACHE_LIMIT,
};
use imsg::csr::{cert_validity_unix, IdsRegistrationKeyPair, IdsRegistrationRsaKeyPair};
use imsg::escrow_enroll::embedded_escrow_root_certs;
use imsg::ids::{
    build_baa_headers, ft_signing_digest_components, AuthSignatureMaterial, BaaCertChain,
    BaaSigner, BAG_KEY_REGISTER,
};
use imsg::message_ops::{
    build_edit, build_reaction, build_rename, build_unsend, parse_edit, parse_reaction,
    parse_rename, parse_unsend, EditPayload, Reaction, ReactionPayload, RenamePayload, TextEffect,
    UnsendPayload,
};
use imsg::messages::{
    gzip_compress, gzip_decompress, pair_decrypt, pair_encrypt, write_bplist, BValue,
    IdsMessageIdentity, IMMessage,
};
use imsg::mmcs::{
    decrypt_v1_attachment, decrypt_v2_chunk, decrypt_v2_manifest, encrypt_v2_chunk,
    encrypt_v2_manifest, validate_apple_mmcs_url,
};
use imsg::mmcs_proto::{V2ManifestChunk, V2ManifestChunkEntry, V2ManifestItem};
use imsg::mmcs_upload::{prepare_attachment, prepare_attachment_v2};
use imsg::ngm::NgmIdentity;
use imsg::ngm_ec::{open_ec, seal_ec};
use imsg::pcs::{decrypt as pcs_decrypt, encrypt as pcs_encrypt};
use imsg::pcs_zone::{unwrap_record, unwrap_zone, wrap_record, wrap_zone};
use imsg::tetra::TetraPrekeyBundle;
use imsg::tetra_session::{TetraConversationIds, TetraSessionState};

struct DummyBaaSigner;
impl BaaSigner for DummyBaaSigner {
    fn baa_cert_chain(&self) -> imsg::Result<BaaCertChain> {
        Ok(BaaCertChain {
            leaf_der: vec![0x30, 0x82, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04],
            intermediate_der: vec![0x30, 0x82, 0x00, 0x04, 0x05, 0x06, 0x07, 0x08],
        })
    }
    fn sign_ecdsa_sha256(&self, payload: &[u8]) -> imsg::Result<Vec<u8>> {
        use sha2::{Digest, Sha256};
        Ok(Sha256::digest(payload).to_vec())
    }
}

#[test]
fn csr_and_ids_baa_signing_pipeline() {
    let rsa_kp = IdsRegistrationRsaKeyPair::generate().unwrap();
    let csr = rsa_kp.csr_der("D:1234567890").unwrap();
    assert!(csr.len() > 200);

    let ec_kp = IdsRegistrationKeyPair::generate().unwrap();
    let ec_csr = ec_kp.csr_der("D:1234567890").unwrap();
    assert!(ec_csr.len() > 100);

    let root_pem = include_str!("../src/adi_apple_root.pem");
    let mut reader = std::io::Cursor::new(root_pem.as_bytes());
    let root_der = rustls_pemfile::certs(&mut reader).next().unwrap().unwrap();
    let (nb, na) = cert_validity_unix(root_der.as_ref()).unwrap();
    assert!(na > nb);

    let push_token = [0xAAu8; 32];
    let body = b"register-plist-body";
    let auth_sig = AuthSignatureMaterial::from_rsa_key_for(
        BAG_KEY_REGISTER,
        "",
        rsa_kp.key(),
        b"dummy-auth-cert",
        body,
        &push_token,
    );
    assert_eq!(auth_sig.nonce.len(), 17);
    assert_eq!(&auth_sig.signature[..2], &[0x01, 0x01]);

    let digest = ft_signing_digest_components(BAG_KEY_REGISTER, "", body, &push_token);
    assert_eq!(digest.len(), 32);

    let headers = build_baa_headers(
        &DummyBaaSigner,
        BAG_KEY_REGISTER,
        "",
        body,
        &push_token,
        1_735_000_000_000,
        true,
    )
    .unwrap();
    assert!(headers.iter().any(|(k, _)| k == "baa-message"));
    assert!(headers.iter().any(|(k, _)| k == "baa-signature"));
    assert!(headers.iter().any(|(k, _)| k == "baa-certs"));
    assert!(headers.iter().any(|(k, _)| k == "x-apple-baa-sig"));
}

#[test]
fn apns_packed_courier_and_statuskit_packets_roundtrip() {
    let rsa = RsaPrivateKey::generate(1024).unwrap();
    let sig = rsa.sign_pkcs1_sha1(b"apns-test");
    assert_eq!(sig.len(), 128);

    let mut send_cache = SendCache::new(DEFAULT_CACHE_LIMIT);
    let mut recv_cache = RecvCache::new(DEFAULT_CACHE_LIMIT);
    let token = vec![0x11; 32];
    let connect_attrs = build_connect_attrs(b"dummy-cert-der", &rsa, Some(&token));
    let wire = pack_encode_with_cache(CMD_CONNECT, &connect_attrs, &mut send_cache);
    let decoded = pack_decode_packet(&wire, &mut recv_cache).unwrap();
    assert_eq!(decoded.command, CMD_CONNECT);

    let payload = write_bplist(&BValue::Dict(vec![
        ("c".into(), BValue::UInt(100)),
        ("t".into(), BValue::Str("hello".into())),
    ]));
    let msg_attrs = vec![
        (
            PackedKey::from_field_id(1),
            PackedValue::Bytes(topic_hash("com.apple.madrid").to_vec()),
        ),
        (PackedKey::from_field_id(2), PackedValue::Bytes(payload)),
        (
            PackedKey::from_field_id(4),
            PackedValue::Bytes(42u32.to_be_bytes().to_vec()),
        ),
    ];
    let msg_wire = pack_encode_with_cache(CMD_MESSAGE, &msg_attrs, &mut send_cache);
    let msg_dec = pack_decode_packet(&msg_wire, &mut recv_cache).unwrap();
    assert_eq!(msg_dec.command, CMD_MESSAGE);

    let sub = ChannelSubscription {
        topic: "com.apple.statuskit".into(),
        channel_id: vec![0x22; 16],
        last_msg_ns: Some(1_700_000_000_000_000_000),
    };
    let sub_pkt = encode_subscribe_channels_packet(&token, 1, std::slice::from_ref(&sub), false);
    let unsub_pkt = encode_unsubscribe_channels_packet(&token, 2, &[sub]);
    assert!(!sub_pkt.is_empty());
    assert!(!unsub_pkt.is_empty());
}

#[test]
fn messaging_pair_ngm_ec_pq3_and_ops_roundtrip() {
    // Legacy Pair
    let alice = IdsMessageIdentity::generate().unwrap();
    let bob = IdsMessageIdentity::generate().unwrap();
    let msg = IMMessage::new_text(
        "Hello clean room",
        vec!["mailto:bob@example.com".into(), "mailto:alice@example.com".into()],
        "mailto:alice@example.com".into(),
    );
    let inner = msg.to_inner_payload().unwrap();
    let gz = gzip_compress(&inner).unwrap();
    assert_eq!(gzip_decompress(&gz).unwrap(), inner);

    let sealed_pair = pair_encrypt(&alice, &bob.public_identity(), &inner).unwrap();
    let opened_pair = pair_decrypt(&bob, &alice.public_identity(), &sealed_pair).unwrap();
    assert_eq!(opened_pair, inner);

    // Classical NGM-EC
    let alice_ngm = NgmIdentity::generate().unwrap();
    let bob_ngm = NgmIdentity::generate().unwrap();
    let ec_ct = seal_ec(
        &alice_ngm,
        &bob_ngm.device_public_compact(),
        &bob_ngm.prekey_public_compact(),
        &inner,
        1,
    )
    .unwrap();
    let ec_pt = open_ec(&bob_ngm, &alice_ngm.device_public_compact(), &ec_ct).unwrap();
    assert_eq!(ec_pt.message, inner);

    // PQ3 / Tetra session round-trip
    let bob_prekey = bob_ngm.build_prekey_data().unwrap();
    let bob_bundle =
        TetraPrekeyBundle::parse_prekey_data(&bob_prekey, &bob_ngm.device_public_compact())
            .unwrap();
    let ids = TetraConversationIds {
        sender_uri: b"mailto:alice@example.com".to_vec(),
        sender_push_token: vec![0xAA; 32],
        sender_id_pub: alice_ngm.device_public_compact().to_vec(),
        receiver_uri: b"mailto:bob@example.com".to_vec(),
        receiver_push_token: vec![0xBB; 32],
        receiver_id_pub: bob_ngm.device_public_compact().to_vec(),
    };
    let mut alice_state = TetraSessionState::from_sender(&alice_ngm, &bob_bundle, &ids).unwrap();
    let outgoing = alice_state.seal_message(&alice_ngm, &inner).unwrap();
    let mut bob_state = TetraSessionState::from_receiver_wire(
        &bob_ngm,
        outgoing.wire(),
        &ids,
        &alice_ngm.device_public_compact(),
    )
    .unwrap();
    let opened = bob_state.open_message(&outgoing).unwrap();
    assert_eq!(opened, inner);

    // Message ops round-trip
    let edit_bin = build_edit(&EditPayload {
        target_guid: "11111111-2222-3333-4444-555555555555".into(),
        part_index: 0,
        new_text: "edited".into(),
        new_html: None,
    })
    .unwrap();
    assert_eq!(parse_edit(&edit_bin).unwrap().new_text, "edited");

    let unsend_bin = build_unsend(&UnsendPayload {
        target_guid: "11111111-2222-3333-4444-555555555555".into(),
        part_index: 0,
    })
    .unwrap();
    assert_eq!(parse_unsend(&unsend_bin).unwrap().part_index, 0);

    let react_bin = build_reaction(&ReactionPayload {
        target_guid: "11111111-2222-3333-4444-555555555555".into(),
        target_part: Some(0),
        target_text: "hi".into(),
        reaction: Reaction::Emoji("🔥".into()),
        enable: true,
        participants: vec!["mailto:bob@example.com".into()],
        after_guid: None,
        sender_guid: None,
        group_name: None,
        sticker_attachment: None,
    })
    .unwrap();
    assert_eq!(parse_reaction(&react_bin).unwrap().reaction, Reaction::Emoji("🔥".into()));

    let rename_bin = build_rename(&RenamePayload {
        new_name: "Clean Room".into(),
        old_name: Some("Old".into()),
        participants: vec!["mailto:a@example.com".into(), "mailto:b@example.com".into()],
        sender_guid: Some("GROUP-1".into()),
    })
    .unwrap();
    assert_eq!(parse_rename(&rename_bin).unwrap().new_name, "Clean Room");
    assert_eq!(TextEffect::from_name("explode"), Some(TextEffect::Explode));
}

#[test]
fn mmcs_v1_v2_and_cloudkit_pcs_and_macos_escrow_cas() {
    // MMCS V1 + V2 round-trip + SSRF rejection
    let key = [0x42u8; 32];
    let pt = b"clean-room attachment payload bytes 1234567890";
    let prep_v1 = prepare_attachment(pt, key);
    let dec_v1 = decrypt_v1_attachment(&key, &prep_v1.ciphertext);
    assert_eq!(dec_v1, pt);

    let prep_v2 = prepare_attachment_v2(pt, key).unwrap();
    assert!(!prep_v2.chunks.is_empty());
    let manifest_key = [0x55u8; 32];
    let manifest = V2ManifestChunk {
        item: Some(V2ManifestItem {
            chunks: vec![V2ManifestChunkEntry {
                key: vec![0x04; 33],
                chunk_len: (pt.len() as u32).to_le_bytes().to_vec(),
            }],
            checksum: vec![0x99; 21],
        }),
    };
    let manifest_wire = encrypt_v2_manifest(&manifest_key, &manifest).unwrap();
    assert_eq!(decrypt_v2_manifest(&manifest_key, &manifest_wire).unwrap(), manifest);

    let chunk_key = [0x04u8; 33];
    let (chunk_ct, chunk_id) = encrypt_v2_chunk(&chunk_key, pt).unwrap();
    let chunk_dec = decrypt_v2_chunk(&chunk_key, &chunk_id, &chunk_ct).unwrap();
    assert_eq!(chunk_dec, pt);

    assert!(validate_apple_mmcs_url("https://cvws.icloud-content.com/B/abc/def", false).is_ok());
    assert!(validate_apple_mmcs_url("https://evil.example.com/B/abc", false).is_err());

    // PCS 3-level unwrap (service key -> zone -> record -> field)
    let svc_priv = [0x21u8; 32];
    let svc_pub_x = imsg::p256::public_x_from_scalar(&svc_priv);
    let zone_master = [0x31u8; 32];
    let zone_priv = [0x41u8; 32];
    let zone_pub_x = imsg::p256::public_x_from_scalar(&zone_priv);
    let zone_pi = wrap_zone(&zone_master, &zone_priv, &svc_pub_x, 5).unwrap();
    let (unwrapped_zm, unwrapped_zpriv) = unwrap_zone(&zone_pi, &svc_priv).unwrap();
    assert_eq!(unwrapped_zm, zone_master);
    assert_eq!(unwrapped_zpriv, zone_priv);

    let rec_key = [0x51u8; 32];
    let rec_pi = wrap_record(&rec_key, &zone_pub_x).unwrap();
    assert_eq!(unwrap_record(&rec_pi, &unwrapped_zpriv).unwrap(), rec_key);

    let ct = pcs_encrypt(&rec_key, b"secret message", b"zone-rec-msgProto").unwrap();
    assert_eq!(pcs_decrypt(&rec_key, &ct, b"zone-rec-msgProto").unwrap(), b"secret message");

    // macOS-extracted Apple Escrow Root CAs
    let roots = embedded_escrow_root_certs();
    assert!(roots.len() >= 4);
}

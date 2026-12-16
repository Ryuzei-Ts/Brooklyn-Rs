use aes::Aes256;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use prost::Message;
use serde::Serialize;
use sha2::Sha256;
use std::collections::HashMap;

use crate::socket::frame::{BinaryNode, NodeContent};
use crate::socket::iq::IqManager;
use crate::socket::noise::{wa_proto, NoiseTransport};
use crate::store::sqlite::SessionStore;

use super::media_cdn::MediaCdnClient;
use super::sync_and_retry::download_and_decompress_history;

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

pub struct LtHash;

impl LtHash {
    pub fn add(hash: &mut [u8; 128], item: &[u8]) {
        let derived = Self::expand_item(item);
        for i in 0..64 {
            let a = u16::from_le_bytes([hash[i * 2], hash[i * 2 + 1]]);
            let b = u16::from_le_bytes([derived[i * 2], derived[i * 2 + 1]]);
            let res = a.wrapping_add(b).to_le_bytes();
            hash[i * 2] = res[0];
            hash[i * 2 + 1] = res[1];
        }
    }

    pub fn subtract(hash: &mut [u8; 128], item: &[u8]) {
        let derived = Self::expand_item(item);
        for i in 0..64 {
            let a = u16::from_le_bytes([hash[i * 2], hash[i * 2 + 1]]);
            let b = u16::from_le_bytes([derived[i * 2], derived[i * 2 + 1]]);
            let res = a.wrapping_sub(b).to_le_bytes();
            hash[i * 2] = res[0];
            hash[i * 2 + 1] = res[1];
        }
    }

    fn expand_item(item: &[u8]) -> [u8; 128] {
        let hk = Hkdf::<Sha256>::new(None, item);
        let mut out = [0u8; 128];
        hk.expand(b"WhatsApp Patch Integrity", &mut out).unwrap();
        out
    }
}

#[derive(Serialize)]
pub struct AppStateSyncResult {
    pub contacts: Vec<serde_json::Value>,
    pub chats: Vec<serde_json::Value>,
}

pub async fn sync_app_state_collection(
    iq: &IqManager,
    transport: &NoiseTransport,
    store: &SessionStore,
    collection: &str,
) -> Result<AppStateSyncResult, String> {
    let (mut current_version, mut lt_hash) = store.get_app_state_version(collection);

    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "s.whatsapp.net".into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "w:sync:app:state".into());

    let mut col_attrs = HashMap::new();
    col_attrs.insert("name".into(), collection.to_string());
    col_attrs.insert("version".into(), current_version.to_string());
    col_attrs.insert(
        "return_snapshot".into(),
        if current_version == 0 {
            "true".into()
        } else {
            "false".into()
        },
    );

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "sync".into(),
            attrs: HashMap::new(),
            content: Some(NodeContent::Children(vec![BinaryNode {
                tag: "collection".into(),
                attrs: col_attrs,
                content: None,
            }])),
        }])),
    };

    let resp = iq.query(transport, node, 20).await?;
    let mut contacts = Vec::new();
    let mut chats = Vec::new();

    if let Some(NodeContent::Children(sync_children)) = &resp.content {
        if let Some(sync_node) = sync_children.iter().find(|n| n.tag == "sync") {
            if let Some(NodeContent::Children(cols)) = &sync_node.content {
                for col in cols {
                    if col.tag != "collection" {
                        continue;
                    }
                    if let Some(NodeContent::Children(items)) = &col.content {
                        for item in items {
                            if item.tag == "snapshot" {
                                if let Some(NodeContent::Bytes(snap_bytes)) = &item.content {
                                    if let Ok(snap) =
                                        wa_proto::SyncdSnapshot::decode(&snap_bytes[..])
                                    {
                                        if let Some(v) = &snap.version {
                                            current_version = v.version;
                                        }
                                        let key_id = snap
                                            .key_id
                                            .as_ref()
                                            .map(|k| k.id.clone())
                                            .unwrap_or_default();
                                        if let Some(master_key) =
                                            store.get_app_state_key(&key_id)
                                        {
                                            for rec in &snap.records {
                                                if let Some(ev) = process_record(
                                                    &master_key,
                                                    rec,
                                                    true,
                                                    &mut lt_hash,
                                                ) {
                                                    classify_event(ev, &mut contacts, &mut chats);
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if item.tag == "patches" {
                                if let Some(NodeContent::Children(patch_nodes)) = &item.content {
                                    for p_node in patch_nodes {
                                        if let Some(NodeContent::Bytes(p_bytes)) = &p_node.content
                                        {
                                            if let Ok(patch) =
                                                wa_proto::SyncdPatch::decode(&p_bytes[..])
                                            {
                                                if let Some(v) = &patch.version {
                                                    current_version = v.version;
                                                }
                                                let key_id = patch
                                                    .key_id
                                                    .as_ref()
                                                    .map(|k| k.id.clone())
                                                    .unwrap_or_default();
                                                if let Some(master_key) =
                                                    store.get_app_state_key(&key_id)
                                                {
                                                    for mut_item in &patch.mutations {
                                                        if let Some(rec) = &mut_item.record {
                                                            let is_set = mut_item.operation == 0;
                                                            if let Some(ev) = process_record(
                                                                &master_key,
                                                                rec,
                                                                is_set,
                                                                &mut lt_hash,
                                                            ) {
                                                                classify_event(
                                                                    ev,
                                                                    &mut contacts,
                                                                    &mut chats,
                                                                );
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    store.save_app_state_version(collection, current_version, &lt_hash)?;
    Ok(AppStateSyncResult { contacts, chats })
}

fn process_record(
    master_key: &[u8],
    rec: &wa_proto::SyncdRecord,
    is_set: bool,
    lt_hash: &mut [u8; 128],
) -> Option<serde_json::Value> {
    let val_blob = &rec.value.as_ref()?.blob;
    if val_blob.len() < 48 {
        return None;
    }

    let hk = Hkdf::<Sha256>::new(None, master_key);
    let mut expanded = [0u8; 160];
    hk.expand(b"WhatsApp Mutation Keys", &mut expanded).ok()?;

    let val_enc_key = &expanded[32..64];
    let val_mac_key = &expanded[64..96];

    let (iv_and_cipher, val_mac) = val_blob.split_at(val_blob.len() - 32);
    let (iv, ciphertext) = iv_and_cipher.split_at(16);

    let mut mac = HmacSha256::new_from_slice(val_mac_key).ok()?;
    mac.update(iv_and_cipher);
    if mac.verify_slice(val_mac).is_err() {
        return None;
    }

    if is_set {
        LtHash::add(lt_hash, val_mac);
    } else {
        LtHash::subtract(lt_hash, val_mac);
    }

    let cipher = Aes256CbcDec::new_from_slices(val_enc_key, iv).ok()?;
    let mut buf = ciphertext.to_vec();
    let plain = cipher.decrypt_padded_mut::<Pkcs7>(&mut buf).ok()?;
    let action_data = wa_proto::SyncActionData::decode(plain).ok()?;

    let index_str = String::from_utf8_lossy(&action_data.index).to_string();
    let index_arr: Vec<String> = serde_json::from_str(&index_str).unwrap_or_default();
    let target_jid = index_arr.get(1).cloned().unwrap_or_default();

    let val = action_data.value?;
    if let Some(c) = val.contact_action {
        return Some(serde_json::json!({
            "kind": "contact",
            "id": target_jid,
            "name": c.full_name,
            "firstName": c.first_name,
            "lid": c.lid_jid
        }));
    }
    if let Some(p) = val.pin_action {
        return Some(serde_json::json!({
            "kind": "chat",
            "id": target_jid,
            "pinned": p.pinned
        }));
    }
    if let Some(a) = val.archive_chat_action {
        return Some(serde_json::json!({
            "kind": "chat",
            "id": target_jid,
            "archived": a.archived
        }));
    }
    if let Some(m) = val.mute_action {
        return Some(serde_json::json!({
            "kind": "chat",
            "id": target_jid,
            "muted": m.muted,
            "muteEndTimestamp": m.mute_end_timestamp
        }));
    }

    None
}

fn classify_event(
    ev: serde_json::Value,
    contacts: &mut Vec<serde_json::Value>,
    chats: &mut Vec<serde_json::Value>,
) {
    if ev["kind"] == "contact" {
        contacts.push(ev);
    } else {
        chats.push(ev);
    }
}

pub async fn process_history_sync_notification(
    cdn: &MediaCdnClient,
    notif: &wa_proto::HistorySyncNotification,
) -> Result<serde_json::Value, String> {
    if notif.media_key.len() != 32 {
        return Err("mediaKey de historial inválido".into());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&notif.media_key);

    let url = format!("https://mmg.whatsapp.net{}", notif.direct_path);
    let raw_proto = download_and_decompress_history(cdn, &url, &key).await?;
    let hs = wa_proto::HistorySync::decode(&raw_proto[..]).map_err(|e| e.to_string())?;

    let mut convs = Vec::with_capacity(hs.conversations.len());
    for c in hs.conversations {
        let mut msgs = Vec::with_capacity(c.messages.len());
        for m in c.messages {
            if let Some(info) = m.message {
                let text = info
                    .message
                    .as_ref()
                    .map(|msg| {
                        if !msg.conversation.is_empty() {
                            msg.conversation.clone()
                        } else if let Some(ext) = &msg.extended_text_message {
                            ext.text.clone()
                        } else {
                            String::new()
                        }
                    })
                    .unwrap_or_default();

                msgs.push(serde_json::json!({
                    "id": info.key.as_ref().map(|k| k.id.clone()).unwrap_or_default(),
                    "fromMe": info.key.as_ref().map(|k| k.from_me).unwrap_or(false),
                    "timestamp": info.message_timestamp,
                    "pushName": info.push_name,
                    "text": text
                }));
            }
        }
        convs.push(serde_json::json!({
            "id": c.id,
            "name": c.name,
            "unreadCount": c.unread_count,
            "archived": c.archived,
            "pinned": c.pinned,
            "messages": msgs
        }));
    }

    let contacts: Vec<serde_json::Value> = hs
        .pushnames
        .into_iter()
        .map(|p| serde_json::json!({"id": p.id, "notify": p.pushname}))
        .collect();

    Ok(serde_json::json!({
        "event": "messaging-history.set",
        "syncType": hs.sync_type,
        "chats": convs,
        "contacts": contacts
    }))
}

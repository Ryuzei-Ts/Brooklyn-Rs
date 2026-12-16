use bytes::BytesMut;
use prost::Message;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::auth::linking::fetch_and_init_sessions_batch;
use crate::crypto::signal::SignalProtocolStore;
use crate::socket::frame::{encode_node, BinaryNode, NodeContent};
use crate::socket::iq::IqManager;
use crate::socket::noise::{wa_proto, NoiseTransport};
use crate::store::sqlite::SessionStore;

use super::groups::GroupCache;
use super::interactive::encode_proto_padded;
use super::multidevice::DeviceCache;

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn build_context_info(
    quoted_id: Option<String>,
    quoted_participant: Option<String>,
    mentions: Option<Vec<String>>,
    is_forwarded: bool,
    expiration: Option<u32>,
) -> Option<wa_proto::ContextInfo> {
    if quoted_id.is_none() && mentions.is_none() && !is_forwarded && expiration.is_none() {
        return None;
    }

    Some(wa_proto::ContextInfo {
        stanza_id: quoted_id.unwrap_or_default(),
        participant: quoted_participant.unwrap_or_default(),
        quoted_message: None,
        mentioned_jid: mentions.unwrap_or_default(),
        is_forwarded,
        expiration: expiration.unwrap_or(0),
    })
}

pub fn wrap_view_once(msg: wa_proto::Message, view_once: bool) -> wa_proto::Message {
    if view_once {
        wa_proto::Message {
            view_once_message_v2: Some(wa_proto::FutureProofMessage {
                message: Some(msg),
            }),
            ..Default::default()
        }
    } else {
        msg
    }
}

pub async fn send_encrypted_proto_message(
    iq: &IqManager,
    transport: &NoiseTransport,
    signal: &mut SignalProtocolStore,
    store: &SessionStore,
    device_cache: &DeviceCache,
    group_cache: &GroupCache,
    me_jid: &str,
    to_jid: &str,
    proto_msg: &wa_proto::Message,
    media_type_attr: Option<&str>,
    extra_nodes: Vec<BinaryNode>,
    status_jid_list: Option<Vec<String>>,
) -> Result<String, String> {
    let msg_id = IqManager::generate_id();
    let padded_plain = encode_proto_padded(proto_msg);

    let is_status = to_jid == "status@broadcast";
    let is_group = to_jid.ends_with("@g.us") || is_status;

    let mut msg_attrs = HashMap::new();
    msg_attrs.insert("to".into(), to_jid.to_string());
    msg_attrs.insert("id".into(), msg_id.clone());
    msg_attrs.insert(
        "type".into(),
        if media_type_attr.is_some() {
            "media".into()
        } else {
            "text".into()
        },
    );

    let mut children = Vec::new();

    if is_group {
        let participant_jids = if is_status {
            let mut list = status_jid_list.unwrap_or_default();
            let base_me = DeviceCache::normalize_base_jid(me_jid);
            if !list.contains(&base_me) {
                list.push(base_me);
            }
            list
        } else {
            let meta = group_cache.get_metadata(iq, transport, to_jid, false).await?;
            meta.participants.into_iter().map(|p| p.id).collect()
        };

        let (skmsg_bytes, dist_opt) =
            signal.encrypt_group_message(to_jid, me_jid, &padded_plain)?;

        let key = format!("{}::{}", to_jid, me_jid);
        if let Some(rec) = signal.sender_keys.get(&key) {
            store.save_sender_key(&key, rec)?;
        }

        if let Some(dist_bytes) = dist_opt {
            let all_devices = device_cache
                .get_devices_for_jids(iq, transport, &participant_jids)
                .await?;
            let target_devices: Vec<String> = all_devices
                .into_iter()
                .filter(|d| d != me_jid)
                .collect();

            if !target_devices.is_empty() {
                fetch_and_init_sessions_batch(iq, transport, signal, store, &target_devices)
                    .await?;

                let dist_proto = wa_proto::Message {
                    sender_key_distribution_message: Some(
                        wa_proto::SenderKeyDistributionMessage {
                            group_id: to_jid.to_string(),
                            axolotl_sender_key_distribution_message: dist_bytes,
                        },
                    ),
                    ..Default::default()
                };
                let dist_padded = encode_proto_padded(&dist_proto);

                let mut to_nodes = Vec::with_capacity(target_devices.len());
                for dev_jid in target_devices {
                    if let Ok((enc_type, enc_bytes)) =
                        signal.encrypt_for_jid(&dev_jid, &dist_padded)
                    {
                        if let Some(sess) = signal.sessions.get(&dev_jid) {
                            let _ = store.save_session(&dev_jid, sess);
                        }
                        let mut to_attrs = HashMap::new();
                        to_attrs.insert("jid".into(), dev_jid);

                        let mut enc_attrs = HashMap::new();
                        enc_attrs.insert("v".into(), "2".into());
                        enc_attrs.insert("type".into(), enc_type);

                        to_nodes.push(BinaryNode {
                            tag: "to".into(),
                            attrs: to_attrs,
                            content: Some(NodeContent::Children(vec![BinaryNode {
                                tag: "enc".into(),
                                attrs: enc_attrs,
                                content: Some(NodeContent::Bytes(enc_bytes)),
                            }])),
                        });
                    }
                }

                if !to_nodes.is_empty() {
                    children.push(BinaryNode {
                        tag: "participants".into(),
                        attrs: HashMap::new(),
                        content: Some(NodeContent::Children(to_nodes)),
                    });
                }
            }
        }

        let mut sk_attrs = HashMap::new();
        sk_attrs.insert("v".into(), "2".into());
        sk_attrs.insert("type".into(), "skmsg".into());
        if let Some(mt) = media_type_attr {
            sk_attrs.insert("mediatype".into(), mt.to_string());
        }

        children.push(BinaryNode {
            tag: "enc".into(),
            attrs: sk_attrs,
            content: Some(NodeContent::Bytes(skmsg_bytes)),
        });
    } else {
        let query_list = vec![to_jid.to_string(), me_jid.to_string()];
        let all_devices = device_cache
            .get_devices_for_jids(iq, transport, &query_list)
            .await?;

        let target_devices: Vec<String> = all_devices
            .into_iter()
            .filter(|d| d != me_jid)
            .collect();

        fetch_and_init_sessions_batch(iq, transport, signal, store, &target_devices).await?;

        let base_target = DeviceCache::normalize_base_jid(to_jid);
        let dsm_proto = wa_proto::Message {
            device_sent_message: Some(wa_proto::DeviceSentMessage {
                destination_jid: base_target.clone(),
                message: Some(proto_msg.clone()),
                phash: String::new(),
            }),
            ..Default::default()
        };
        let dsm_padded = encode_proto_padded(&dsm_proto);

        let mut to_nodes = Vec::with_capacity(target_devices.len());

        for dev_jid in target_devices {
            let is_own_companion = DeviceCache::normalize_base_jid(&dev_jid) != base_target;
            let payload_to_enc = if is_own_companion {
                &dsm_padded
            } else {
                &padded_plain
            };

            if let Ok((enc_type, enc_bytes)) = signal.encrypt_for_jid(&dev_jid, payload_to_enc) {
                if let Some(sess) = signal.sessions.get(&dev_jid) {
                    let _ = store.save_session(&dev_jid, sess);
                }
                let mut to_attrs = HashMap::new();
                to_attrs.insert("jid".into(), dev_jid);

                let mut enc_attrs = HashMap::new();
                enc_attrs.insert("v".into(), "2".into());
                enc_attrs.insert("type".into(), enc_type);
                if let Some(mt) = media_type_attr {
                    enc_attrs.insert("mediatype".into(), mt.to_string());
                }

                to_nodes.push(BinaryNode {
                    tag: "to".into(),
                    attrs: to_attrs,
                    content: Some(NodeContent::Children(vec![BinaryNode {
                        tag: "enc".into(),
                        attrs: enc_attrs,
                        content: Some(NodeContent::Bytes(enc_bytes)),
                    }])),
                });
            }
        }

        children.push(BinaryNode {
            tag: "participants".into(),
            attrs: HashMap::new(),
            content: Some(NodeContent::Children(to_nodes)),
        });
    }

    children.extend(extra_nodes);

    let node = BinaryNode {
        tag: "message".into(),
        attrs: msg_attrs,
        content: Some(NodeContent::Children(children)),
    };

    let mut buf = BytesMut::with_capacity(1024);
    encode_node(&node, &mut buf);
    transport.send_encrypted(&buf).await?;

    Ok(msg_id)
}

pub async fn send_receipt_ack(
    transport: &NoiseTransport,
    to_jid: &str,
    msg_id: &str,
    participant: Option<&str>,
    receipt_type: Option<&str>,
) -> Result<(), String> {
    let mut attrs = HashMap::new();
    attrs.insert("to".into(), to_jid.to_string());
    attrs.insert("id".into(), msg_id.to_string());

    if let Some(p) = participant {
        attrs.insert("participant".into(), p.to_string());
    }
    if let Some(rt) = receipt_type {
        attrs.insert("type".into(), rt.to_string());
    }

    let node = BinaryNode {
        tag: "receipt".into(),
        attrs,
        content: None,
    };

    let mut buf = BytesMut::with_capacity(256);
    encode_node(&node, &mut buf);
    transport.send_encrypted(&buf).await
}

pub fn unwrap_and_unpad_proto(raw: &[u8]) -> Result<wa_proto::Message, String> {
    if raw.is_empty() {
        return Err("Payload vacío".into());
    }
    let pad_len = raw[raw.len() - 1] as usize;
    let end = if pad_len > 0 && pad_len <= 16 && pad_len < raw.len() {
        raw.len() - pad_len
    } else {
        raw.len()
    };
    let mut msg = wa_proto::Message::decode(&raw[..end]).map_err(|e| e.to_string())?;
    if let Some(dsm) = msg.device_sent_message {
        if let Some(inner) = dsm.message {
            msg = *inner;
        }
    }
    if let Some(vo) = msg.view_once_message {
        if let Some(inner) = vo.message {
            msg = *inner;
        }
    } else if let Some(vo2) = msg.view_once_message_v2 {
        if let Some(inner) = vo2.message {
            msg = *inner;
        }
    }
    Ok(msg)
}

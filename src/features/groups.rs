use bytes::{Buf, BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use prost::Message;
use sha2::Sha256;
use std::collections::HashMap;

use crate::crypto::signal::{KeyPair, PreKeyBundle, SessionRecord, SignalProtocolStore};
use crate::socket::frame::{encode_node, BinaryNode, NodeContent};
use crate::socket::iq::IqManager;
use crate::socket::noise::{wa_proto, NoiseTransport};
use crate::store::sqlite::{AuthCredentials, SessionStore};

type HmacSha256 = Hmac<Sha256>;

pub async fn handle_pair_device_sign(
    transport: &NoiseTransport,
    store: &SessionStore,
    creds: &mut AuthCredentials,
    iq_node: &BinaryNode,
) -> Result<String, String> {
    let iq_id = iq_node
        .attrs
        .get("id")
        .cloned()
        .unwrap_or_else(IqManager::generate_id);

    let children = match &iq_node.content {
        Some(NodeContent::Children(c)) => c,
        _ => return Err("Nodo pair-device-sign sin hijos".into()),
    };

    let pair_sign = children
        .iter()
        .find(|n| n.tag == "pair-device-sign")
        .ok_or("Falta pair-device-sign")?;

    let sign_children = match &pair_sign.content {
        Some(NodeContent::Children(c)) => c,
        _ => return Err("pair-device-sign vacío".into()),
    };

    let mut device_jid = String::new();
    let mut signed_identity_bytes = Vec::new();

    for child in sign_children {
        if child.tag == "device" {
            if let Some(j) = child.attrs.get("jid") {
                device_jid = j.clone();
            }
        } else if child.tag == "device-identity" {
            if let Some(NodeContent::Bytes(b)) = &child.content {
                signed_identity_bytes = b.clone();
            }
        }
    }

    let hmac_msg = wa_proto::AdvSignedDeviceIdentityHmac::decode(&signed_identity_bytes[..])
        .map_err(|e| e.to_string())?;

    let mut mac = HmacSha256::new_from_slice(&creds.adv_secret_key).unwrap();
    mac.update(&hmac_msg.details);
    mac.verify_slice(&hmac_msg.hmac)
        .map_err(|_| "Firma HMAC ADV inválida".to_string())?;

    let mut signed_identity = wa_proto::AdvSignedDeviceIdentity::decode(&hmac_msg.details[..])
        .map_err(|e| e.to_string())?;

    let mut id_priv = [0u8; 32];
    id_priv.copy_from_slice(&creds.identity_private);
    let signing_key = SigningKey::from_bytes(&id_priv);

    let mut msg_to_sign = Vec::with_capacity(
        6 + signed_identity.details.len() + creds.identity_public.len(),
    );
    msg_to_sign.extend_from_slice(&[0x06, 0x01]);
    msg_to_sign.extend_from_slice(&signed_identity.details);
    msg_to_sign.extend_from_slice(&creds.identity_public);

    let signature = signing_key.sign(&msg_to_sign);
    signed_identity.device_signature = signature.to_bytes().to_vec();

    creds.me_jid = Some(device_jid.clone());
    creds.account_details = Some(signed_identity.details.clone());
    creds.account_signature = Some(signed_identity.account_signature.clone());
    creds.account_signature_key = Some(signed_identity.account_signature_key.clone());
    store.save_creds(creds)?;

    let mut reply_identity = signed_identity.clone();
    reply_identity.account_signature_key = vec![];
    let reply_bytes = reply_identity.encode_to_vec();

    let mut res_attrs = HashMap::new();
    res_attrs.insert("to".into(), "s.whatsapp.net".into());
    res_attrs.insert("type".into(), "result".into());
    res_attrs.insert("id".into(), iq_id);

    let res_node = BinaryNode {
        tag: "iq".into(),
        attrs: res_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "pair-device-sign".into(),
            attrs: HashMap::new(),
            content: Some(NodeContent::Children(vec![BinaryNode {
                tag: "device-identity".into(),
                attrs: {
                    let mut a = HashMap::new();
                    a.insert("key-index".into(), "0".into());
                    a
                },
                content: Some(NodeContent::Bytes(reply_bytes)),
            }])),
        }])),
    };

    let mut buf = BytesMut::new();
    encode_node(&res_node, &mut buf);
    transport
        .send_encrypted(&buf)
        .await
        .map_err(|e| e.to_string())?;

    Ok(device_jid)
}

pub async fn upload_pre_keys(
    iq: &IqManager,
    transport: &NoiseTransport,
    signal: &SignalProtocolStore,
) -> Result<(), String> {
    let mut reg_bytes = BytesMut::with_capacity(4);
    reg_bytes.put_u32(signal.registration_id);

    let mut spk_id_bytes = BytesMut::with_capacity(3);
    spk_id_bytes.put_u8(((signal.signed_pre_key_id >> 16) & 0xFF) as u8);
    spk_id_bytes.put_u16((signal.signed_pre_key_id & 0xFFFF) as u16);

    let signing_key = SigningKey::from_bytes(&signal.identity.private);
    let mut spk_to_sign = Vec::with_capacity(33);
    spk_to_sign.push(0x05);
    spk_to_sign.extend_from_slice(&signal.signed_pre_key.public);
    let spk_sig = signing_key.sign(&spk_to_sign).to_bytes().to_vec();

    let mut prekey_nodes = Vec::with_capacity(signal.one_time_pre_keys.len());
    for (&id, kp) in &signal.one_time_pre_keys {
        let mut id_buf = BytesMut::with_capacity(3);
        id_buf.put_u8(((id >> 16) & 0xFF) as u8);
        id_buf.put_u16((id & 0xFFFF) as u16);

        prekey_nodes.push(BinaryNode {
            tag: "key".into(),
            attrs: HashMap::new(),
            content: Some(NodeContent::Children(vec![
                BinaryNode {
                    tag: "id".into(),
                    attrs: HashMap::new(),
                    content: Some(NodeContent::Bytes(id_buf.to_vec())),
                },
                BinaryNode {
                    tag: "value".into(),
                    attrs: HashMap::new(),
                    content: Some(NodeContent::Bytes(kp.public.to_vec())),
                },
            ])),
        });
    }

    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "s.whatsapp.net".into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "encrypt".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![
            BinaryNode {
                tag: "registration".into(),
                attrs: HashMap::new(),
                content: Some(NodeContent::Bytes(reg_bytes.to_vec())),
            },
            BinaryNode {
                tag: "type".into(),
                attrs: HashMap::new(),
                content: Some(NodeContent::Bytes(vec![0x05])),
            },
            BinaryNode {
                tag: "identity".into(),
                attrs: HashMap::new(),
                content: Some(NodeContent::Bytes(signal.identity.public.to_vec())),
            },
            BinaryNode {
                tag: "list".into(),
                attrs: HashMap::new(),
                content: Some(NodeContent::Children(prekey_nodes)),
            },
            BinaryNode {
                tag: "skey".into(),
                attrs: HashMap::new(),
                content: Some(NodeContent::Children(vec![
                    BinaryNode {
                        tag: "id".into(),
                        attrs: HashMap::new(),
                        content: Some(NodeContent::Bytes(spk_id_bytes.to_vec())),
                    },
                    BinaryNode {
                        tag: "value".into(),
                        attrs: HashMap::new(),
                        content: Some(NodeContent::Bytes(signal.signed_pre_key.public.to_vec())),
                    },
                    BinaryNode {
                        tag: "signature".into(),
                        attrs: HashMap::new(),
                        content: Some(NodeContent::Bytes(spk_sig)),
                    },
                ])),
            },
        ])),
    };

    iq.query(transport, node, 15).await?;
    Ok(())
}

pub async fn replenish_pre_keys_if_needed(
    iq: &IqManager,
    transport: &NoiseTransport,
    signal: &mut SignalProtocolStore,
    store: &SessionStore,
    force: bool,
) -> Result<(), String> {
    if !force && signal.one_time_pre_keys.len() >= 25 {
        return Ok(());
    }

    let max_id = signal
        .one_time_pre_keys
        .keys()
        .copied()
        .max()
        .unwrap_or(100);

    for i in 1..=50u32 {
        let new_id = max_id + i;
        let kp = KeyPair::generate();
        store.save_pre_key(new_id, &kp)?;
        signal.one_time_pre_keys.insert(new_id, kp);
    }

    upload_pre_keys(iq, transport, signal).await
}

pub async fn fetch_and_init_sessions_batch(
    iq: &IqManager,
    transport: &NoiseTransport,
    signal: &mut SignalProtocolStore,
    store: &SessionStore,
    target_jids: &[String],
) -> Result<(), String> {
    let missing: Vec<String> = target_jids
        .iter()
        .filter(|j| !signal.sessions.contains_key(*j))
        .cloned()
        .collect();

    if missing.is_empty() {
        return Ok(());
    }

    let user_nodes: Vec<BinaryNode> = missing
        .iter()
        .map(|jid| {
            let mut u_attrs = HashMap::new();
            u_attrs.insert("jid".into(), jid.clone());
            BinaryNode {
                tag: "user".into(),
                attrs: u_attrs,
                content: None,
            }
        })
        .collect();

    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "s.whatsapp.net".into());
    iq_attrs.insert("type".into(), "get".into());
    iq_attrs.insert("xmlns".into(), "encrypt".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "key".into(),
            attrs: HashMap::new(),
            content: Some(NodeContent::Children(user_nodes)),
        }])),
    };

    let resp = iq.query(transport, node, 15).await?;
    let list_node = match &resp.content {
        Some(NodeContent::Children(c)) => c.iter().find(|n| n.tag == "list"),
        _ => None,
    }
    .ok_or("Respuesta PreKey sin lista")?;

    let users = match &list_node.content {
        Some(NodeContent::Children(c)) => c,
        _ => return Err("Lista de usuarios vacía".into()),
    };

    for user_node in users {
        if user_node.tag != "user" {
            continue;
        }
        let jid = match user_node.attrs.get("jid") {
            Some(j) => j.clone(),
            None => continue,
        };
        let user_children = match &user_node.content {
            Some(NodeContent::Children(c)) => c,
            _ => continue,
        };

        let mut reg_id = 0u32;
        let mut identity_key = [0u8; 32];
        let mut spk_id = 0u32;
        let mut spk_pub = [0u8; 32];
        let mut opk_id = None;
        let mut opk_pub = None;

        for item in user_children {
            match item.tag.as_str() {
                "registration" => {
                    if let Some(NodeContent::Bytes(b)) = &item.content {
                        if b.len() >= 4 {
                            reg_id = Bytes::copy_from_slice(b).get_u32();
                        }
                    }
                }
                "identity" => {
                    if let Some(NodeContent::Bytes(b)) = &item.content {
                        identity_key = SessionRecord::strip_dj_prefix(b)?;
                    }
                }
                "skey" => {
                    if let Some(NodeContent::Children(sc)) = &item.content {
                        for s in sc {
                            if s.tag == "id" {
                                if let Some(NodeContent::Bytes(b)) = &s.content {
                                    spk_id = read_be_u24(b);
                                }
                            } else if s.tag == "value" {
                                if let Some(NodeContent::Bytes(b)) = &s.content {
                                    spk_pub = SessionRecord::strip_dj_prefix(b)?;
                                }
                            }
                        }
                    }
                }
                "key" => {
                    if let Some(NodeContent::Children(kc)) = &item.content {
                        for k in kc {
                            if k.tag == "id" {
                                if let Some(NodeContent::Bytes(b)) = &k.content {
                                    opk_id = Some(read_be_u24(b));
                                }
                            } else if k.tag == "value" {
                                if let Some(NodeContent::Bytes(b)) = &k.content {
                                    opk_pub = Some(SessionRecord::strip_dj_prefix(b)?);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        let bundle = PreKeyBundle {
            registration_id: reg_id,
            pre_key_id: opk_id,
            pre_key_public: opk_pub,
            signed_pre_key_id: spk_id,
            signed_pre_key_public: spk_pub,
            identity_key,
        };

        let session = SessionRecord::init_outbound(
            signal.identity.clone(),
            signal.registration_id,
            &bundle,
        );
        store.save_session(&jid, &session)?;
        signal.sessions.insert(jid, session);
    }

    Ok(())
}

fn read_be_u24(b: &[u8]) -> u32 {
    match b.len() {
        3 => ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32),
        4 => Bytes::copy_from_slice(b).get_u32(),
        _ => 0,
    }
}

use bytes::BytesMut;
use dashmap::DashMap;
use prost::Message;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::auth::linking::fetch_and_init_sessions_batch;
use crate::crypto::signal::SignalProtocolStore;
use crate::socket::frame::{encode_node, BinaryNode, NodeContent};
use crate::socket::iq::IqManager;
use crate::socket::noise::{wa_proto, NoiseTransport};
use crate::store::sqlite::SessionStore;

use super::interactive::encode_proto_padded;

#[derive(Clone)]
pub struct CachedOutboundMessage {
    pub to_jid: String,
    pub proto_bytes: Vec<u8>,
    pub media_type_attr: Option<String>,
    pub created_at: Instant,
}

pub struct OutboundRetryCache {
    items: DashMap<String, CachedOutboundMessage>,
}

impl OutboundRetryCache {
    pub fn new() -> Self {
        Self {
            items: DashMap::new(),
        }
    }

    pub fn put(
        &self,
        msg_id: String,
        to_jid: String,
        proto_msg: &wa_proto::Message,
        media_type_attr: Option<&str>,
    ) {
        if self.items.len() > 2000 {
            let now = Instant::now();
            self.items
                .retain(|_, v| now.duration_since(v.created_at) < Duration::from_secs(300));
        }

        self.items.insert(
            msg_id,
            CachedOutboundMessage {
                to_jid,
                proto_bytes: proto_msg.encode_to_vec(),
                media_type_attr: media_type_attr.map(|s| s.to_string()),
                created_at: Instant::now(),
            },
        );
    }

    pub async fn handle_retry_and_resend(
        &self,
        iq: &IqManager,
        transport: &NoiseTransport,
        signal: &mut SignalProtocolStore,
        store: &SessionStore,
        receipt_node: &BinaryNode,
    ) -> Result<Option<(String, String, u32)>, String> {
        if receipt_node.tag != "receipt" {
            return Ok(None);
        }
        if receipt_node.attrs.get("type").map(|s| s.as_str()) != Some("retry") {
            return Ok(None);
        }

        let from = match receipt_node.attrs.get("from") {
            Some(f) => f.clone(),
            None => return Ok(None),
        };
        let msg_id = match receipt_node.attrs.get("id") {
            Some(i) => i.clone(),
            None => return Ok(None),
        };
        let target_device = receipt_node
            .attrs
            .get("participant")
            .cloned()
            .unwrap_or_else(|| from.clone());

        let mut retry_count = 1u32;
        if let Some(NodeContent::Children(children)) = &receipt_node.content {
            if let Some(retry_node) = children.iter().find(|n| n.tag == "retry") {
                if let Some(cnt) = retry_node.attrs.get("count").and_then(|c| c.parse().ok()) {
                    retry_count = cnt;
                }
            }
        }

        if retry_count >= 5 {
            return Ok(Some((from, msg_id, retry_count)));
        }

        signal.sessions.remove(&target_device);
        let _ = store.delete_session(&target_device);

        if let Some(cached) = self.items.get(&msg_id).map(|v| v.clone()) {
            let proto = wa_proto::Message::decode(&cached.proto_bytes[..])
                .map_err(|e| e.to_string())?;
            let padded = encode_proto_padded(&proto);

            fetch_and_init_sessions_batch(
                iq,
                transport,
                signal,
                store,
                std::slice::from_ref(&target_device),
            )
            .await?;

            let (enc_type, enc_bytes) = signal.encrypt_for_jid(&target_device, &padded)?;
            if let Some(sess) = signal.sessions.get(&target_device) {
                let _ = store.save_session(&target_device, sess);
            }

            let mut msg_attrs = HashMap::new();
            msg_attrs.insert("to".into(), cached.to_jid);
            msg_attrs.insert("id".into(), msg_id.clone());
            msg_attrs.insert(
                "type".into(),
                if cached.media_type_attr.is_some() {
                    "media".into()
                } else {
                    "text".into()
                },
            );
            if from.ends_with("@g.us") {
                msg_attrs.insert("participant".into(), target_device.clone());
            }

            let mut enc_attrs = HashMap::new();
            enc_attrs.insert("v".into(), "2".into());
            enc_attrs.insert("type".into(), enc_type);
            enc_attrs.insert("count".into(), retry_count.to_string());
            if let Some(mt) = &cached.media_type_attr {
                enc_attrs.insert("mediatype".into(), mt.clone());
            }

            let node = BinaryNode {
                tag: "message".into(),
                attrs: msg_attrs,
                content: Some(NodeContent::Children(vec![BinaryNode {
                    tag: "enc".into(),
                    attrs: enc_attrs,
                    content: Some(NodeContent::Bytes(enc_bytes)),
                }])),
            };

            let mut buf = BytesMut::with_capacity(1024);
            encode_node(&node, &mut buf);
            transport
                .send_encrypted(&buf)
                .await
                .map_err(|e| e.to_string())?;
        }

        Ok(Some((from, msg_id, retry_count)))
    }
}

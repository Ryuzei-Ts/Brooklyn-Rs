use std::collections::HashMap;

use crate::socket::frame::{BinaryNode, NodeContent};
use crate::socket::iq::IqManager;
use crate::socket::noise::{wa_proto, NoiseTransport};
use super::interactive::encode_proto_padded;

pub async fn newsletter_follow(
    iq: &IqManager,
    transport: &NoiseTransport,
    newsletter_jid: &str,
) -> Result<BinaryNode, String> {
    let mut attrs = HashMap::new();
    attrs.insert("to".into(), newsletter_jid.into());
    attrs.insert("type".into(), "set".into());
    attrs.insert("xmlns".into(), "newsletter".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "follow".into(),
            attrs: HashMap::new(),
            content: None,
        }])),
    };

    iq.query(transport, node, 15).await
}

pub async fn newsletter_unfollow(
    iq: &IqManager,
    transport: &NoiseTransport,
    newsletter_jid: &str,
) -> Result<BinaryNode, String> {
    let mut attrs = HashMap::new();
    attrs.insert("to".into(), newsletter_jid.into());
    attrs.insert("type".into(), "set".into());
    attrs.insert("xmlns".into(), "newsletter".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "unfollow".into(),
            attrs: HashMap::new(),
            content: None,
        }])),
    };

    iq.query(transport, node, 15).await
}

pub async fn newsletter_send_text(
    transport: &NoiseTransport,
    newsletter_jid: &str,
    text: &str,
) -> Result<String, String> {
    let msg_id = IqManager::generate_id();
    let proto = wa_proto::Message {
        conversation: text.to_string(),
        ..Default::default()
    };
    let payload = encode_proto_padded(&proto);

    let mut attrs = HashMap::new();
    attrs.insert("to".into(), newsletter_jid.into());
    attrs.insert("type".into(), "text".into());
    attrs.insert("id".into(), msg_id.clone());

    let mut enc_attrs = HashMap::new();
    enc_attrs.insert("v".into(), "2".into());
    enc_attrs.insert("type".into(), "plaintext".into());

    let node = BinaryNode {
        tag: "message".into(),
        attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "plaintext".into(),
            attrs: enc_attrs,
            content: Some(NodeContent::Bytes(payload)),
        }])),
    };

    let mut buf = bytes::BytesMut::new();
    crate::socket::frame::encode_node(&node, &mut buf);
    transport
        .send_encrypted(&buf)
        .await
        .map_err(|e| e.to_string())?;

    Ok(msg_id)
}

pub async fn newsletter_react(
    transport: &NoiseTransport,
    newsletter_jid: &str,
    server_msg_id: &str,
    emoji: &str,
) -> Result<(), String> {
    let mut attrs = HashMap::new();
    attrs.insert("to".into(), newsletter_jid.into());
    attrs.insert("type".into(), "reaction".into());
    attrs.insert("id".into(), IqManager::generate_id());
    attrs.insert("server_id".into(), server_msg_id.into());

    let mut react_attrs = HashMap::new();
    react_attrs.insert("code".into(), emoji.into());

    let node = BinaryNode {
        tag: "message".into(),
        attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "reaction".into(),
            attrs: react_attrs,
            content: None,
        }])),
    };

    let mut buf = bytes::BytesMut::new();
    crate::socket::frame::encode_node(&node, &mut buf);
    transport
        .send_encrypted(&buf)
        .await
        .map_err(|e| e.to_string())
}

pub async fn newsletter_fetch_messages(
    iq: &IqManager,
    transport: &NoiseTransport,
    newsletter_jid: &str,
    count: u32,
) -> Result<BinaryNode, String> {
    let mut attrs = HashMap::new();
    attrs.insert("to".into(), newsletter_jid.into());
    attrs.insert("type".into(), "get".into());
    attrs.insert("xmlns".into(), "newsletter".into());

    let mut msg_attrs = HashMap::new();
    msg_attrs.insert("count".into(), count.to_string());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "messages".into(),
            attrs: msg_attrs,
            content: None,
        }])),
    };

    iq.query(transport, node, 15).await
}

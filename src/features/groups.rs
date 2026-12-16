use std::collections::HashMap;

use crate::socket::frame::{encode_node, BinaryNode, NodeContent};
use crate::socket::iq::IqManager;
use crate::socket::noise::NoiseTransport;
use bytes::BytesMut;

pub async fn group_create(
    iq: &IqManager,
    transport: &NoiseTransport,
    subject: &str,
    participants: Vec<String>,
) -> Result<BinaryNode, String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "g.us".into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "w:g2".into());

    let mut create_attrs = HashMap::new();
    create_attrs.insert("subject".into(), subject.into());

    let participant_nodes: Vec<BinaryNode> = participants
        .into_iter()
        .map(|jid| {
            let mut a = HashMap::new();
            a.insert("jid".into(), jid);
            BinaryNode {
                tag: "participant".into(),
                attrs: a,
                content: None,
            }
        })
        .collect();

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "create".into(),
            attrs: create_attrs,
            content: Some(NodeContent::Children(participant_nodes)),
        }])),
    };

    iq.query(transport, node, 15).await
}

pub async fn group_participants_update(
    iq: &IqManager,
    transport: &NoiseTransport,
    group_jid: &str,
    participants: Vec<String>,
    action: &str,
) -> Result<BinaryNode, String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), group_jid.into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "w:g2".into());

    let participant_nodes: Vec<BinaryNode> = participants
        .into_iter()
        .map(|jid| {
            let mut a = HashMap::new();
            a.insert("jid".into(), jid);
            BinaryNode {
                tag: "participant".into(),
                attrs: a,
                content: None,
            }
        })
        .collect();

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: action.into(),
            attrs: HashMap::new(),
            content: Some(NodeContent::Children(participant_nodes)),
        }])),
    };

    iq.query(transport, node, 15).await
}

pub async fn group_invite_code(
    iq: &IqManager,
    transport: &NoiseTransport,
    group_jid: &str,
) -> Result<BinaryNode, String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), group_jid.into());
    iq_attrs.insert("type".into(), "get".into());
    iq_attrs.insert("xmlns".into(), "w:g2".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "invite".into(),
            attrs: HashMap::new(),
            content: None,
        }])),
    };

    iq.query(transport, node, 15).await
}

pub async fn send_presence_update(
    transport: &NoiseTransport,
    to_jid: &str,
    presence_type: &str,
) -> Result<(), String> {
    let mut attrs = HashMap::new();
    attrs.insert("to".into(), to_jid.into());

    let node = match presence_type {
        "composing" | "recording" | "paused" => {
            let mut state_attrs = HashMap::new();
            if presence_type == "recording" {
                state_attrs.insert("media".into(), "audio".into());
            }
            let tag_name = if presence_type == "paused" {
                "paused"
            } else {
                "composing"
            };
            BinaryNode {
                tag: "chatstate".into(),
                attrs,
                content: Some(NodeContent::Children(vec![BinaryNode {
                    tag: tag_name.into(),
                    attrs: state_attrs,
                    content: None,
                }])),
            }
        }
        _ => {
            attrs.insert("type".into(), presence_type.into());
            BinaryNode {
                tag: "presence".into(),
                attrs,
                content: None,
            }
        }
    };

    let mut buf = BytesMut::new();
    encode_node(&node, &mut buf);
    transport.send_encrypted(&buf).await
}

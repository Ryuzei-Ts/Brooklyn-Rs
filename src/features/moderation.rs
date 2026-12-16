use std::collections::HashMap;

use crate::socket::frame::{BinaryNode, NodeContent};
use crate::socket::iq::IqManager;
use crate::socket::noise::NoiseTransport;

pub async fn report_user_or_message(
    iq: &IqManager,
    transport: &NoiseTransport,
    target_jid: &str,
    message_id: Option<&str>,
    raw_message_bytes: Option<Vec<u8>>,
    spam_flow: &str,
) -> Result<BinaryNode, String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "s.whatsapp.net".into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "spam".into());

    let mut spam_attrs = HashMap::new();
    spam_attrs.insert("jid".into(), target_jid.into());
    spam_attrs.insert("spam_flow".into(), spam_flow.into());

    let mut children = Vec::new();
    if let Some(msg_id) = message_id {
        let mut msg_attrs = HashMap::new();
        msg_attrs.insert("id".into(), msg_id.into());
        msg_attrs.insert("from".into(), target_jid.into());

        let content = raw_message_bytes.map(|b| {
            NodeContent::Children(vec![BinaryNode {
                tag: "raw".into(),
                attrs: {
                    let mut a = HashMap::new();
                    a.insert("v".into(), "2".into());
                    a
                },
                content: Some(NodeContent::Bytes(b)),
            }])
        });

        children.push(BinaryNode {
            tag: "message".into(),
            attrs: msg_attrs,
            content,
        });
    }

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "spam_list".into(),
            attrs: spam_attrs,
            content: if children.is_empty() {
                None
            } else {
                Some(NodeContent::Children(children))
            },
        }])),
    };

    iq.query(transport, node, 15).await
}

pub async fn update_block_status(
    iq: &IqManager,
    transport: &NoiseTransport,
    target_jid: &str,
    block: bool,
) -> Result<BinaryNode, String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "s.whatsapp.net".into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "blocklist".into());

    let mut item_attrs = HashMap::new();
    item_attrs.insert("action".into(), if block { "block" } else { "unblock" }.into());
    item_attrs.insert("jid".into(), target_jid.into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "item".into(),
            attrs: item_attrs,
            content: None,
        }])),
    };

    iq.query(transport, node, 15).await
}

pub async fn check_number_exists(
    iq: &IqManager,
    transport: &NoiseTransport,
    phone_number: &str,
) -> Result<BinaryNode, String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "s.whatsapp.net".into());
    iq_attrs.insert("type".into(), "get".into());
    iq_attrs.insert("xmlns".into(), "usync".into());

    let mut usync_attrs = HashMap::new();
    usync_attrs.insert("sid".into(), IqManager::generate_id());
    usync_attrs.insert("mode".into(), "query".into());
    usync_attrs.insert("last".into(), "true".into());
    usync_attrs.insert("index".into(), "0".into());
    usync_attrs.insert("context".into(), "interactive".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "usync".into(),
            attrs: usync_attrs,
            content: Some(NodeContent::Children(vec![
                BinaryNode {
                    tag: "query".into(),
                    attrs: HashMap::new(),
                    content: Some(NodeContent::Children(vec![BinaryNode {
                        tag: "contact".into(),
                        attrs: HashMap::new(),
                        content: None,
                    }])),
                },
                BinaryNode {
                    tag: "list".into(),
                    attrs: HashMap::new(),
                    content: Some(NodeContent::Children(vec![BinaryNode {
                        tag: "user".into(),
                        attrs: HashMap::new(),
                        content: Some(NodeContent::Children(vec![BinaryNode {
                            tag: "contact".into(),
                            attrs: HashMap::new(),
                            content: Some(NodeContent::String(format!("+{}", phone_number))),
                        }])),
                    }])),
                },
            ])),
        }])),
    };

    iq.query(transport, node, 15).await
}

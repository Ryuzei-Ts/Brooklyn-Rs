use std::collections::HashMap;

use crate::socket::frame::{BinaryNode, NodeContent};
use crate::socket::iq::IqManager;
use crate::socket::noise::NoiseTransport;

pub async fn get_profile_picture(
    iq: &IqManager,
    transport: &NoiseTransport,
    target_jid: &str,
    high_res: bool,
) -> Result<String, String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "s.whatsapp.net".into());
    iq_attrs.insert("target".into(), target_jid.into());
    iq_attrs.insert("type".into(), "get".into());
    iq_attrs.insert("xmlns".into(), "w:profile:picture".into());

    let mut pic_attrs = HashMap::new();
    pic_attrs.insert("type".into(), if high_res { "image" } else { "preview" }.into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "picture".into(),
            attrs: pic_attrs,
            content: None,
        }])),
    };

    let resp = iq.query(transport, node, 15).await?;
    if let Some(NodeContent::Children(children)) = &resp.content {
        if let Some(pic) = children.iter().find(|n| n.tag == "picture") {
            if let Some(url) = pic.attrs.get("url") {
                return Ok(url.clone());
            }
        }
    }
    Err("Foto de perfil no disponible".into())
}

pub async fn update_profile_status(
    iq: &IqManager,
    transport: &NoiseTransport,
    status_text: &str,
) -> Result<(), String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "s.whatsapp.net".into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "status".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "status".into(),
            attrs: HashMap::new(),
            content: Some(NodeContent::String(status_text.into())),
        }])),
    };

    iq.query(transport, node, 15).await?;
    Ok(())
}

pub async fn fetch_blocklist(
    iq: &IqManager,
    transport: &NoiseTransport,
) -> Result<Vec<String>, String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "s.whatsapp.net".into());
    iq_attrs.insert("type".into(), "get".into());
    iq_attrs.insert("xmlns".into(), "blocklist".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: None,
    };

    let resp = iq.query(transport, node, 15).await?;
    let mut blocked = Vec::new();
    if let Some(NodeContent::Children(children)) = &resp.content {
        if let Some(list) = children.iter().find(|n| n.tag == "list") {
            if let Some(NodeContent::Children(items)) = &list.content {
                for item in items {
                    if item.tag == "item" {
                        if let Some(jid) = item.attrs.get("jid") {
                            blocked.push(jid.clone());
                        }
                    }
                }
            }
        }
    }
    Ok(blocked)
}

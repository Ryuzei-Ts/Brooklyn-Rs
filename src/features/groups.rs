use bytes::BytesMut;
use dashmap::DashMap;
use serde::Serialize;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::socket::frame::{encode_node, BinaryNode, NodeContent};
use crate::socket::iq::IqManager;
use crate::socket::noise::NoiseTransport;

#[derive(Clone, Serialize)]
pub struct GroupParticipant {
    pub id: String,
    pub admin: Option<String>,
}

#[derive(Clone, Serialize)]
pub struct GroupMetadata {
    pub id: String,
    pub subject: String,
    pub owner: String,
    pub creation: u64,
    pub desc: String,
    pub announce: bool,
    pub restrict: bool,
    pub participants: Vec<GroupParticipant>,
}

pub struct GroupCache {
    entries: DashMap<String, (GroupMetadata, Instant)>,
}

impl GroupCache {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    pub fn invalidate(&self, group_jid: &str) {
        self.entries.remove(group_jid);
    }

    pub async fn get_metadata(
        &self,
        iq: &IqManager,
        transport: &NoiseTransport,
        group_jid: &str,
        force_refresh: bool,
    ) -> Result<GroupMetadata, String> {
        if !force_refresh {
            if let Some(entry) = self.entries.get(group_jid) {
                if Instant::now().duration_since(entry.1) < Duration::from_secs(300) {
                    return Ok(entry.0.clone());
                }
            }
        }

        let mut iq_attrs = HashMap::new();
        iq_attrs.insert("to".into(), group_jid.into());
        iq_attrs.insert("type".into(), "get".into());
        iq_attrs.insert("xmlns".into(), "w:g2".into());

        let mut q_attrs = HashMap::new();
        q_attrs.insert("request".into(), "interactive".into());

        let node = BinaryNode {
            tag: "iq".into(),
            attrs: iq_attrs,
            content: Some(NodeContent::Children(vec![BinaryNode {
                tag: "query".into(),
                attrs: q_attrs,
                content: None,
            }])),
        };

        let resp = iq.query(transport, node, 15).await?;
        let group_node = match &resp.content {
            Some(NodeContent::Children(c)) => c.iter().find(|n| n.tag == "group"),
            _ => None,
        }
        .ok_or("Nodo group no encontrado")?;

        let meta = parse_group_node(group_node);
        self.entries
            .insert(group_jid.to_string(), (meta.clone(), Instant::now()));
        Ok(meta)
    }
}

pub fn parse_group_node(g: &BinaryNode) -> GroupMetadata {
    let raw_id = g.attrs.get("id").cloned().unwrap_or_default();
    let id = if raw_id.contains('@') {
        raw_id
    } else {
        format!("{}@g.us", raw_id)
    };

    let subject = g.attrs.get("subject").cloned().unwrap_or_default();
    let owner = g.attrs.get("creator").cloned().unwrap_or_default();
    let creation = g
        .attrs
        .get("creation")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    let mut desc = String::new();
    let mut announce = false;
    let mut restrict = false;
    let mut participants = Vec::new();

    if let Some(NodeContent::Children(children)) = &g.content {
        for c in children {
            match c.tag.as_str() {
                "announcement" => announce = true,
                "locked" => restrict = true,
                "description" => {
                    if let Some(NodeContent::Children(dc)) = &c.content {
                        if let Some(body) = dc.iter().find(|n| n.tag == "body") {
                            if let Some(NodeContent::String(s)) = &body.content {
                                desc = s.clone();
                            } else if let Some(NodeContent::Bytes(b)) = &body.content {
                                desc = String::from_utf8_lossy(b).to_string();
                            }
                        }
                    }
                }
                "participant" => {
                    if let Some(jid) = c.attrs.get("jid") {
                        participants.push(GroupParticipant {
                            id: jid.clone(),
                            admin: c.attrs.get("type").cloned(),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    GroupMetadata {
        id,
        subject,
        owner,
        creation,
        desc,
        announce,
        restrict,
        participants,
    }
}

pub async fn group_fetch_all_participating(
    iq: &IqManager,
    transport: &NoiseTransport,
) -> Result<Vec<GroupMetadata>, String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "g.us".into());
    iq_attrs.insert("type".into(), "get".into());
    iq_attrs.insert("xmlns".into(), "w:g2".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "participating".into(),
            attrs: HashMap::new(),
            content: Some(NodeContent::Children(vec![
                BinaryNode {
                    tag: "participants".into(),
                    attrs: HashMap::new(),
                    content: None,
                },
                BinaryNode {
                    tag: "description".into(),
                    attrs: HashMap::new(),
                    content: None,
                },
            ])),
        }])),
    };

    let resp = iq.query(transport, node, 20).await?;
    let mut groups = Vec::new();

    if let Some(NodeContent::Children(children)) = &resp.content {
        if let Some(groups_node) = children.iter().find(|n| n.tag == "groups") {
            if let Some(NodeContent::Children(g_list)) = &groups_node.content {
                for g in g_list {
                    if g.tag == "group" {
                        groups.push(parse_group_node(g));
                    }
                }
            }
        }
    }

    Ok(groups)
}

pub async fn group_create(
    iq: &IqManager,
    transport: &NoiseTransport,
    subject: &str,
    participants: Vec<String>,
) -> Result<GroupMetadata, String> {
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

    let resp = iq.query(transport, node, 15).await?;
    let g_node = match &resp.content {
        Some(NodeContent::Children(c)) => c.iter().find(|n| n.tag == "group"),
        _ => None,
    }
    .ok_or("No se recibió grupo creado")?;

    Ok(parse_group_node(g_node))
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

pub async fn group_update_subject(
    iq: &IqManager,
    transport: &NoiseTransport,
    group_jid: &str,
    subject: &str,
) -> Result<(), String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), group_jid.into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "w:g2".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "subject".into(),
            attrs: HashMap::new(),
            content: Some(NodeContent::String(subject.into())),
        }])),
    };

    iq.query(transport, node, 15).await?;
    Ok(())
}

pub async fn group_update_description(
    iq: &IqManager,
    transport: &NoiseTransport,
    group_jid: &str,
    description: &str,
) -> Result<(), String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), group_jid.into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "w:g2".into());

    let mut desc_attrs = HashMap::new();
    desc_attrs.insert("id".into(), IqManager::generate_id());

    let content = if description.is_empty() {
        desc_attrs.insert("delete".into(), "true".into());
        None
    } else {
        Some(NodeContent::Children(vec![BinaryNode {
            tag: "body".into(),
            attrs: HashMap::new(),
            content: Some(NodeContent::String(description.into())),
        }]))
    };

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "description".into(),
            attrs: desc_attrs,
            content,
        }])),
    };

    iq.query(transport, node, 15).await?;
    Ok(())
}

pub async fn group_setting_update(
    iq: &IqManager,
    transport: &NoiseTransport,
    group_jid: &str,
    setting: &str,
) -> Result<(), String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), group_jid.into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "w:g2".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: setting.into(),
            attrs: HashMap::new(),
            content: None,
        }])),
    };

    iq.query(transport, node, 15).await?;
    Ok(())
}

pub async fn group_leave(
    iq: &IqManager,
    transport: &NoiseTransport,
    group_jid: &str,
) -> Result<(), String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "g.us".into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "w:g2".into());

    let mut g_attrs = HashMap::new();
    g_attrs.insert("id".into(), group_jid.into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "leave".into(),
            attrs: HashMap::new(),
            content: Some(NodeContent::Children(vec![BinaryNode {
                tag: "group".into(),
                attrs: g_attrs,
                content: None,
            }])),
        }])),
    };

    iq.query(transport, node, 15).await?;
    Ok(())
}

pub async fn group_invite_code(
    iq: &IqManager,
    transport: &NoiseTransport,
    group_jid: &str,
    revoke: bool,
) -> Result<String, String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), group_jid.into());
    iq_attrs.insert("type".into(), if revoke { "set" } else { "get" }.into());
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

    let resp = iq.query(transport, node, 15).await?;
    if let Some(NodeContent::Children(children)) = &resp.content {
        if let Some(inv) = children.iter().find(|n| n.tag == "invite") {
            if let Some(code) = inv.attrs.get("code") {
                return Ok(code.clone());
            }
        }
    }
    Err("Código de invitación no encontrado".into())
}

pub async fn group_accept_invite(
    iq: &IqManager,
    transport: &NoiseTransport,
    code: &str,
) -> Result<String, String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "g.us".into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "w:g2".into());

    let mut inv_attrs = HashMap::new();
    inv_attrs.insert("code".into(), code.into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "invite".into(),
            attrs: inv_attrs,
            content: None,
        }])),
    };

    let resp = iq.query(transport, node, 15).await?;
    if let Some(NodeContent::Children(children)) = &resp.content {
        if let Some(g) = children.iter().find(|n| n.tag == "group") {
            if let Some(jid) = g.attrs.get("jid") {
                return Ok(jid.clone());
            }
        }
    }
    Err("No se pudo unir al grupo".into())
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
    transport
        .send_encrypted(&buf)
        .await
        .map_err(|e| e.to_string())
}

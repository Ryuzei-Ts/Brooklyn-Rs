use dashmap::DashMap;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::socket::frame::{BinaryNode, NodeContent};
use crate::socket::iq::IqManager;
use crate::socket::noise::NoiseTransport;

pub struct DeviceCache {
    entries: DashMap<String, (Vec<String>, Instant)>,
}

impl DeviceCache {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    pub fn normalize_base_jid(jid: &str) -> String {
        let (user_part, raw_server) = jid.split_once('@').unwrap_or((jid, "s.whatsapp.net"));
        let base_user = user_part.split(':').next().unwrap_or(user_part);
        let server = match raw_server {
            "c.us" | "hosted" => "s.whatsapp.net",
            "hosted.lid" => "lid",
            other => other,
        };
        format!("{}@{}", base_user, server)
    }

    pub fn is_lid(jid: &str) -> bool {
        let (_, raw_server) = jid.split_once('@').unwrap_or((jid, ""));
        raw_server == "lid" || raw_server == "hosted.lid"
    }

    pub fn same_user(jid_a: &str, jid_b: &str) -> bool {
        if jid_a.is_empty() || jid_b.is_empty() {
            return false;
        }
        Self::normalize_base_jid(jid_a) == Self::normalize_base_jid(jid_b)
    }

    pub fn invalidate(&self, jid: &str) {
        let base = Self::normalize_base_jid(jid);
        self.entries.remove(&base);
    }

    pub async fn get_devices_for_jids(
        &self,
        iq: &IqManager,
        transport: &NoiseTransport,
        jids: &[String],
    ) -> Result<Vec<String>, String> {
        let mut resolved = Vec::new();
        let mut to_query = Vec::new();
        let now = Instant::now();

        for jid in jids {
            let base = Self::normalize_base_jid(jid);
            let (_, server) = base.split_once('@').unwrap_or((&base, "s.whatsapp.net"));
            if server != "s.whatsapp.net" && server != "lid" {
                continue;
            }
            if let Some(entry) = self.entries.get(&base) {
                if now.duration_since(entry.1) < Duration::from_secs(300) {
                    resolved.extend(entry.0.clone());
                    continue;
                }
            }
            if !to_query.contains(&base) {
                to_query.push(base);
            }
        }

        if to_query.is_empty() {
            return Ok(resolved);
        }

        let user_nodes: Vec<BinaryNode> = to_query
            .iter()
            .map(|base| {
                let mut u_attrs = HashMap::new();
                u_attrs.insert("jid".into(), base.clone());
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
        iq_attrs.insert("xmlns".into(), "usync".into());

        let mut usync_attrs = HashMap::new();
        usync_attrs.insert("sid".into(), IqManager::generate_id());
        usync_attrs.insert("mode".into(), "query".into());
        usync_attrs.insert("last".into(), "true".into());
        usync_attrs.insert("index".into(), "0".into());
        usync_attrs.insert("context".into(), "message".into());

        let mut dev_attrs = HashMap::new();
        dev_attrs.insert("version".into(), "2".into());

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
                            tag: "devices".into(),
                            attrs: dev_attrs,
                            content: None,
                        }])),
                    },
                    BinaryNode {
                        tag: "list".into(),
                        attrs: HashMap::new(),
                        content: Some(NodeContent::Children(user_nodes)),
                    },
                ])),
            }])),
        };

        let resp = iq.query(transport, node, 15).await?;
        let mut parsed_map: HashMap<String, Vec<String>> = HashMap::new();

        if let Some(NodeContent::Children(usync_children)) = &resp.content {
            if let Some(usync_node) = usync_children.iter().find(|n| n.tag == "usync") {
                if let Some(NodeContent::Children(sections)) = &usync_node.content {
                    if let Some(list_node) = sections.iter().find(|n| n.tag == "list") {
                        if let Some(NodeContent::Children(users)) = &list_node.content {
                            for u in users {
                                if let Some(u_jid) = u.attrs.get("jid") {
                                    let base = Self::normalize_base_jid(u_jid);
                                    let (user_num, server) =
                                        base.split_once('@').unwrap_or((&base, "s.whatsapp.net"));
                                    let mut dev_jids = Vec::new();

                                    if let Some(NodeContent::Children(u_children)) = &u.content {
                                        if let Some(devices_node) =
                                            u_children.iter().find(|n| n.tag == "devices")
                                        {
                                            if let Some(NodeContent::Children(d_children)) =
                                                &devices_node.content
                                            {
                                                if let Some(d_list) = d_children
                                                    .iter()
                                                    .find(|n| n.tag == "device-list")
                                                {
                                                    if let Some(NodeContent::Children(devs)) =
                                                        &d_list.content
                                                    {
                                                        for d in devs {
                                                            if d.tag == "device" {
                                                                if let Some(explicit_jid) =
                                                                    d.attrs.get("jid")
                                                                {
                                                                    dev_jids
                                                                        .push(explicit_jid.clone());
                                                                } else {
                                                                    let id = d
                                                                        .attrs
                                                                        .get("id")
                                                                        .map(|s| s.as_str())
                                                                        .unwrap_or("0");
                                                                    if id == "0" {
                                                                        dev_jids.push(format!(
                                                                            "{}@{}",
                                                                            user_num, server
                                                                        ));
                                                                    } else {
                                                                        dev_jids.push(format!(
                                                                            "{}:{}@{}",
                                                                            user_num, id, server
                                                                        ));
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    if dev_jids.is_empty() {
                                        dev_jids.push(base.clone());
                                    }
                                    parsed_map.insert(base, dev_jids);
                                }
                            }
                        }
                    }
                }
            }
        }

        for base in to_query {
            let list = parsed_map.remove(&base).unwrap_or_else(|| vec![base.clone()]);
            resolved.extend(list.clone());
            self.entries.insert(base, (list, Instant::now()));
        }

        Ok(resolved)
    }
}

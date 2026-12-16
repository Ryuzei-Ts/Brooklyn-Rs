use bytes::BytesMut;
use dashmap::DashMap;
use rand::RngCore;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::frame::{encode_node, BinaryNode};
use super::noise::NoiseTransport;

pub struct IqManager {
    pending: Arc<DashMap<String, oneshot::Sender<BinaryNode>>>,
}

impl IqManager {
    pub fn new() -> Self {
        Self {
            pending: Arc::new(DashMap::new()),
        }
    }

    pub fn generate_id() -> String {
        let mut bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut bytes);
        format!(
            "BRK{}",
            bytes
                .iter()
                .map(|b| format!("{:02X}", b))
                .collect::<String>()
        )
    }

    pub async fn query(
        &self,
        transport: &NoiseTransport,
        mut node: BinaryNode,
        timeout_secs: u64,
    ) -> Result<BinaryNode, String> {
        let id = node
            .attrs
            .entry("id".to_string())
            .or_insert_with(Self::generate_id)
            .clone();

        let (tx, rx) = oneshot::channel();
        self.pending.insert(id.clone(), tx);

        let mut buf = BytesMut::with_capacity(512);
        encode_node(&node, &mut buf);
        if let Err(e) = transport.send_encrypted(&buf).await {
            self.pending.remove(&id);
            return Err(e.to_string());
        }

        match timeout(Duration::from_secs(timeout_secs), rx).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) => Err("Canal IQ cerrado".into()),
            Err(_) => {
                self.pending.remove(&id);
                Err("Timeout IQ".into())
            }
        }
    }

    pub fn resolve(&self, node: BinaryNode) -> bool {
        if node.tag == "iq" {
            if let Some(id) = node.attrs.get("id") {
                if let Some((_, tx)) = self.pending.remove(id) {
                    let _ = tx.send(node);
                    return true;
                }
            }
        }
        false
    }
}

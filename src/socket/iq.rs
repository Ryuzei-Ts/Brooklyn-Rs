use rand::RngCore;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{oneshot, Mutex};
use tokio::time::timeout;

use super::frame::{encode_node, BinaryNode};
use super::noise::NoiseTransport;
use bytes::BytesMut;

pub struct IqManager {
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<BinaryNode>>>>,
}

impl IqManager {
    pub fn new() -> Self {
        Self {
            pending: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn generate_id() -> String {
        let mut bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut bytes);
        format!("brk-{}", bytes.iter().map(|b| format!("{:02x}", b)).collect::<String>())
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
        {
            let mut map = self.pending.lock().await;
            map.insert(id.clone(), tx);
        }

        let mut buf = BytesMut::new();
        encode_node(&node, &mut buf);
        transport.send_encrypted(&buf).await?;

        match timeout(Duration::from_secs(timeout_secs), rx).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) => Err("Canal IQ cerrado".into()),
            Err(_) => {
                let mut map = self.pending.lock().await;
                map.remove(&id);
                Err("Timeout esperando respuesta IQ".into())
            }
        }
    }

    pub async fn resolve(&self, node: BinaryNode) -> bool {
        if node.tag == "iq" {
            if let Some(id) = node.attrs.get("id") {
                let mut map = self.pending.lock().await;
                if let Some(tx) = map.remove(id) {
                    let _ = tx.send(node);
                    return true;
                }
            }
        }
        false
    }
}

use flate2::read::ZlibDecoder;
use std::io::Read;

use crate::crypto::media_crypto::decrypt_media;
use crate::crypto::signal::SignalProtocolStore;
use crate::socket::frame::{BinaryNode, NodeContent};
use crate::store::sqlite::SessionStore;

use super::media_cdn::MediaCdnClient;

pub async fn download_and_decompress_history(
    cdn: &MediaCdnClient,
    url: &str,
    media_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let decrypted = cdn
        .download(url, media_key, crate::crypto::media_crypto::MediaType::Document)
        .await?;

    let mut decoder = ZlibDecoder::new(&decrypted[..]);
    let mut raw_proto = Vec::new();
    decoder
        .read_to_end(&mut raw_proto)
        .map_err(|e| e.to_string())?;
    Ok(raw_proto)
}

pub fn handle_retry_receipt(
    signal: &mut SignalProtocolStore,
    store: &SessionStore,
    receipt_node: &BinaryNode,
) -> Option<(String, String, u32)> {
    if receipt_node.tag != "receipt" {
        return None;
    }
    if receipt_node.attrs.get("type").map(|s| s.as_str()) != Some("retry") {
        return None;
    }

    let from = receipt_node.attrs.get("from")?.clone();
    let msg_id = receipt_node.attrs.get("id")?.clone();
    let sender = receipt_node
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

    if retry_count >= 2 {
        signal.sessions.remove(&sender);
        let _ = store.delete_session(&sender);
    }

    Some((from, msg_id, retry_count))
}

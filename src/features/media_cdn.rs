use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashMap;
use tokio::sync::RwLock;

use crate::crypto::media_crypto::{decrypt_media, encrypt_media, MediaType};
use crate::socket::frame::{BinaryNode, NodeContent};
use crate::socket::iq::IqManager;
use crate::socket::low_latency::build_fast_http_client;
use crate::socket::noise::NoiseTransport;

#[derive(Clone)]
pub struct MediaConnInfo {
    pub auth: String,
    pub hosts: Vec<String>,
}

#[derive(Deserialize)]
struct CdnUploadResponse {
    url: String,
    direct_path: String,
}

pub struct MediaCdnClient {
    http: Client,
    conn_cache: RwLock<Option<MediaConnInfo>>,
}

impl MediaCdnClient {
    pub fn new() -> Self {
        Self {
            http: build_fast_http_client(),
            conn_cache: RwLock::new(None),
        }
    }

    pub async fn get_media_conn(
        &self,
        iq: &IqManager,
        transport: &NoiseTransport,
    ) -> Result<MediaConnInfo, String> {
        {
            let guard = self.conn_cache.read().await;
            if let Some(info) = guard.as_ref() {
                return Ok(info.clone());
            }
        }

        let mut iq_attrs = HashMap::new();
        iq_attrs.insert("to".into(), "s.whatsapp.net".into());
        iq_attrs.insert("type".into(), "set".into());
        iq_attrs.insert("xmlns".into(), "w:m".into());

        let node = BinaryNode {
            tag: "iq".into(),
            attrs: iq_attrs,
            content: Some(NodeContent::Children(vec![BinaryNode {
                tag: "media_conn".into(),
                attrs: HashMap::new(),
                content: None,
            }])),
        };

        let resp = iq.query(transport, node, 15).await?;
        let mc_node = match &resp.content {
            Some(NodeContent::Children(c)) => c.iter().find(|n| n.tag == "media_conn"),
            _ => None,
        }
        .ok_or("Sin media_conn en respuesta")?;

        let auth = mc_node
            .attrs
            .get("auth")
            .cloned()
            .ok_or("Sin token auth en media_conn")?;

        let mut hosts = Vec::new();
        if let Some(NodeContent::Children(children)) = &mc_node.content {
            for h in children {
                if h.tag == "host" {
                    if let Some(hostname) = h.attrs.get("hostname") {
                        hosts.push(hostname.clone());
                    }
                }
            }
        }

        if hosts.is_empty() {
            hosts.push("mmg.whatsapp.net".to_string());
        }

        let info = MediaConnInfo { auth, hosts };
        {
            let mut guard = self.conn_cache.write().await;
            *guard = Some(info.clone());
        }

        Ok(info)
    }

    pub async fn upload(
        &self,
        iq: &IqManager,
        transport: &NoiseTransport,
        raw_bytes: &[u8],
        media_type: MediaType,
    ) -> Result<(String, String, [u8; 32], [u8; 32], [u8; 32], u64), String> {
        let conn = self.get_media_conn(iq, transport).await?;
        let file_len = raw_bytes.len() as u64;
        let mut media_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut media_key);
        let enc = encrypt_media(raw_bytes, &media_key, media_type_clone(&media_type))?;

        let path_segment = match media_type {
            MediaType::Image => "image",
            MediaType::Video => "video",
            MediaType::Audio => "audio",
            MediaType::Document => "document",
            MediaType::Sticker => "sticker",
        };

        let token = URL_SAFE_NO_PAD.encode(enc.file_enc_sha256);
        let url = format!(
            "https://{}/mms/{}/{}?auth={}&token={}",
            conn.hosts[0], path_segment, token, conn.auth, token
        );

        let resp = self
            .http
            .post(&url)
            .header("Content-Type", "application/octet-stream")
            .header("Origin", "https://web.whatsapp.com")
            .body(enc.enc_file)
            .send()
            .await
            .map_err(|e| e.to_string())?;

        if !resp.status().is_success() {
            let mut guard = self.conn_cache.write().await;
            *guard = None;
            return Err(format!("Error HTTP CDN: {}", resp.status()));
        }

        let parsed: CdnUploadResponse = resp.json().await.map_err(|e| e.to_string())?;

        Ok((
            parsed.url,
            parsed.direct_path,
            enc.media_key,
            enc.file_sha256,
            enc.file_enc_sha256,
            file_len,
        ))
    }

    pub async fn download(
        &self,
        url: &str,
        media_key: &[u8; 32],
        media_type: MediaType,
    ) -> Result<Vec<u8>, String> {
        let resp = self
            .http
            .get(url)
            .header("Origin", "https://web.whatsapp.com")
            .send()
            .await
            .map_err(|e| e.to_string())?;

        let enc_bytes = resp.bytes().await.map_err(|e| e.to_string())?;
        decrypt_media(&enc_bytes, media_key, media_type)
    }
}

fn media_type_clone(mt: &MediaType) -> MediaType {
    match mt {
        MediaType::Image => MediaType::Image,
        MediaType::Video => MediaType::Video,
        MediaType::Audio => MediaType::Audio,
        MediaType::Document => MediaType::Document,
        MediaType::Sticker => MediaType::Sticker,
    }
}

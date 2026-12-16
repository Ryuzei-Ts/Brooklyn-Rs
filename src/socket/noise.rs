use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use prost::Message;
use snow::{Builder, TransportState};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};
use tokio::time::{interval, sleep};
use tokio_socks::tcp::Socks5Stream;
use tokio_tungstenite::{
    client_async_tls_with_config,
    tungstenite::{client::IntoClientRequest, Message as WsMessage},
    MaybeTlsStream, WebSocketStream,
};

use super::frame::{decode_node, encode_node, BinaryNode, NodeContent};
use crate::store::sqlite::AuthCredentials;

pub mod wa_proto {
    include!(concat!(env!("OUT_DIR"), "/wa.rs"));
}

const NOISE_PATTERN: &str = "Noise_XX_25519_AESGCM_SHA256";
const WA_HEADER: &[u8] = &[b'W', b'A', 6, 3];
const WA_WS_URL: &str = "wss://web.whatsapp.com/ws/chat";

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type BoxedStream = Box<dyn AsyncStream>;
pub type WsWriter = SplitSink<WebSocketStream<MaybeTlsStream<BoxedStream>>, WsMessage>;
pub type WsReader = SplitStream<WebSocketStream<MaybeTlsStream<BoxedStream>>>;

pub struct NoiseTransport {
    pub writer: Arc<Mutex<WsWriter>>,
    pub transport: Arc<Mutex<TransportState>>,
    pub alive: Arc<AtomicBool>,
}

impl NoiseTransport {
    pub async fn connect(
        client_payload: wa_proto::ClientPayload,
        creds: &AuthCredentials,
        proxy_addr: Option<&str>,
    ) -> Result<(Self, WsReader), String> {
        let mut req = WA_WS_URL
            .into_client_request()
            .map_err(|e| e.to_string())?;
        req.headers_mut()
            .insert("Origin", "https://web.whatsapp.com".parse().unwrap());

        let boxed_tcp: BoxedStream = if let Some(proxy) = proxy_addr {
            let clean_proxy = proxy.trim_start_matches("socks5://");
            let socks = Socks5Stream::connect(clean_proxy, "web.whatsapp.com:443")
                .await
                .map_err(|e| e.to_string())?;
            Box::new(socks)
        } else {
            let tcp = TcpStream::connect("web.whatsapp.com:443")
                .await
                .map_err(|e| e.to_string())?;
            Box::new(tcp)
        };

        let (ws, _) = client_async_tls_with_config(req, boxed_tcp, None, None)
            .await
            .map_err(|e| e.to_string())?;

        let (mut writer, mut reader) = ws.split();

        let builder = Builder::new(NOISE_PATTERN.parse().unwrap());
        let mut noise = builder
            .local_private_key(&creds.noise_private)
            .prologue(WA_HEADER)
            .build_initiator()
            .map_err(|e| e.to_string())?;

        let mut eph_buf = vec![0u8; 65535];
        let len = noise.write_message(&[], &mut eph_buf).map_err(|e| e.to_string())?;

        let client_hello = wa_proto::HandshakeMessage {
            client_hello: Some(wa_proto::handshake_message::ClientHello {
                ephemeral: eph_buf[..len].to_vec(),
                r#static: vec![],
                payload: vec![],
            }),
            server_hello: None,
            client_finish: None,
        };

        let mut init_frame = BytesMut::new();
        init_frame.put_slice(WA_HEADER);
        Self::pack_frame(&client_hello.encode_to_vec(), &mut init_frame);
        writer
            .send(WsMessage::Binary(init_frame.to_vec()))
            .await
            .map_err(|e| e.to_string())?;

        let server_msg = reader
            .next()
            .await
            .ok_or("Socket cerrado en handshake")?
            .map_err(|e| e.to_string())?;

        let raw_data = match server_msg {
            WsMessage::Binary(b) => b,
            _ => return Err("Respuesta no binaria".into()),
        };

        let frame_data = &raw_data[3..];
        let server_handshake =
            wa_proto::HandshakeMessage::decode(frame_data).map_err(|e| e.to_string())?;
        let server_hello = server_handshake.server_hello.ok_or("Sin ServerHello")?;

        let mut server_in = Vec::new();
        server_in.extend_from_slice(&server_hello.ephemeral);
        server_in.extend_from_slice(&server_hello.r#static);
        server_in.extend_from_slice(&server_hello.payload);

        let mut dec_buf = vec![0u8; 65535];
        noise
            .read_message(&server_in, &mut dec_buf)
            .map_err(|e| e.to_string())?;

        let payload_bytes = client_payload.encode_to_vec();
        let mut finish_buf = vec![0u8; 65535];
        let finish_len = noise
            .write_message(&payload_bytes, &mut finish_buf)
            .map_err(|e| e.to_string())?;

        let (static_part, payload_part) = finish_buf[..finish_len].split_at(48);

        let client_finish = wa_proto::HandshakeMessage {
            client_hello: None,
            server_hello: None,
            client_finish: Some(wa_proto::handshake_message::ClientFinish {
                r#static: static_part.to_vec(),
                payload: payload_part.to_vec(),
            }),
        };

        let mut finish_frame = BytesMut::new();
        Self::pack_frame(&client_finish.encode_to_vec(), &mut finish_frame);
        writer
            .send(WsMessage::Binary(finish_frame.to_vec()))
            .await
            .map_err(|e| e.to_string())?;

        let transport = noise.into_transport_mode().map_err(|e| e.to_string())?;
        let alive = Arc::new(AtomicBool::new(true));

        let instance = Self {
            writer: Arc::new(Mutex::new(writer)),
            transport: Arc::new(Mutex::new(transport)),
            alive: alive.clone(),
        };

        instance.spawn_keep_alive();

        Ok((instance, reader))
    }

    fn spawn_keep_alive(&self) {
        let writer = self.writer.clone();
        let transport = self.transport.clone();
        let alive = self.alive.clone();

        tokio::spawn(async move {
            let mut ticker = interval(Duration::from_secs(20));
            ticker.tick().await;

            loop {
                ticker.tick().await;
                if !alive.load(Ordering::SeqCst) {
                    break;
                }

                let mut attrs = HashMap::new();
                attrs.insert("to".into(), "s.whatsapp.net".into());
                attrs.insert("type".into(), "get".into());
                attrs.insert("xmlns".into(), "w:p".into());
                attrs.insert("id".into(), format!("ping-{}", rand::random::<u32>()));

                let ping_node = BinaryNode {
                    tag: "iq".into(),
                    attrs,
                    content: None,
                };

                let mut plain = BytesMut::new();
                encode_node(&ping_node, &mut plain);

                let mut ciphertext = vec![0u8; plain.len() + 16];
                let enc_res = {
                    let mut t = transport.lock().await;
                    t.write_message(&plain, &mut ciphertext)
                };

                if let Ok(len) = enc_res {
                    let mut frame = BytesMut::new();
                    Self::pack_frame(&ciphertext[..len], &mut frame);
                    let mut w = writer.lock().await;
                    if w.send(WsMessage::Binary(frame.to_vec())).await.is_err() {
                        alive.store(false, Ordering::SeqCst);
                        break;
                    }
                } else {
                    alive.store(false, Ordering::SeqCst);
                    break;
                }
            }
        });
    }

    pub async fn send_encrypted(&self, plaintext: &[u8]) -> Result<(), String> {
        if !self.alive.load(Ordering::SeqCst) {
            return Err("Conexión cerrada".into());
        }

        let mut ciphertext = vec![0u8; plaintext.len() + 16];
        let len = {
            let mut t = self.transport.lock().await;
            t.write_message(plaintext, &mut ciphertext)
                .map_err(|e| e.to_string())?
        };

        let mut frame = BytesMut::new();
        Self::pack_frame(&ciphertext[..len], &mut frame);
        let mut w = self.writer.lock().await;
        if let Err(e) = w.send(WsMessage::Binary(frame.to_vec())).await {
            self.alive.store(false, Ordering::SeqCst);
            return Err(e.to_string());
        }
        Ok(())
    }

    pub async fn decrypt_frame(&self, raw_frame: &[u8]) -> Result<Vec<BinaryNode>, String> {
        let mut cursor = Bytes::copy_from_slice(raw_frame);
        let mut nodes = Vec::new();

        while cursor.remaining() >= 3 {
            let b1 = cursor.get_u8() as usize;
            let b2 = cursor.get_u16() as usize;
            let frame_len = (b1 << 16) | b2;

            if cursor.remaining() < frame_len {
                break;
            }

            let payload = cursor.copy_to_bytes(frame_len);
            let mut plaintext = vec![0u8; payload.len()];
            let len = {
                let mut t = self.transport.lock().await;
                t.read_message(&payload, &mut plaintext)
                    .map_err(|e| e.to_string())?
            };

            let mut node_buf = Bytes::copy_from_slice(&plaintext[..len]);
            if let Ok(node) = decode_node(&mut node_buf) {
                nodes.push(node);
            }
        }

        Ok(nodes)
    }

    pub fn disconnect(&self) {
        self.alive.store(false, Ordering::SeqCst);
    }

    pub fn build_qr_string(ref_token: &str, creds: &AuthCredentials) -> String {
        format!(
            "{},{},{},{}",
            ref_token,
            BASE64.encode(&creds.noise_public),
            BASE64.encode(&creds.identity_public),
            BASE64.encode(&creds.adv_secret_key)
        )
    }

    fn pack_frame(data: &[u8], out: &mut BytesMut) {
        let len = data.len();
        out.put_u8(((len >> 16) & 0xFF) as u8);
        out.put_u16((len & 0xFFFF) as u16);
        out.put_slice(data);
    }
}

pub struct ConnectionSupervisor {
    pub active_transport: Arc<Mutex<Option<Arc<NoiseTransport>>>>,
    pub should_reconnect: Arc<AtomicBool>,
}

impl ConnectionSupervisor {
    pub fn new() -> Self {
        Self {
            active_transport: Arc::new(Mutex::new(None)),
            should_reconnect: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn start_loop<F>(
        &self,
        creds: AuthCredentials,
        payload: wa_proto::ClientPayload,
        proxy_addr: Option<String>,
        mut on_node: F,
    ) -> mpsc::UnboundedReceiver<String>
    where
        F: FnMut(BinaryNode) + Send + 'static,
    {
        let (status_tx, status_rx) = mpsc::unbounded_channel();
        let transport_slot = self.active_transport.clone();
        let reconnect_flag = self.should_reconnect.clone();

        tokio::spawn(async move {
            let mut backoff_secs = 2u64;

            while reconnect_flag.load(Ordering::SeqCst) {
                let _ = status_tx.send("connecting".to_string());

                match NoiseTransport::connect(
                    payload.clone(),
                    &creds,
                    proxy_addr.as_deref(),
                )
                .await
                {
                    Ok((nt, mut reader)) => {
                        backoff_secs = 2;
                        let nt_arc = Arc::new(nt);
                        {
                            let mut guard = transport_slot.lock().await;
                            *guard = Some(nt_arc.clone());
                        }

                        let _ = status_tx.send("open".to_string());

                        while let Some(msg_res) = reader.next().await {
                            match msg_res {
                                Ok(WsMessage::Binary(raw)) => {
                                    if let Ok(nodes) = nt_arc.decrypt_frame(&raw).await {
                                        for node in nodes {
                                            on_node(node);
                                        }
                                    }
                                }
                                Ok(WsMessage::Close(_)) | Err(_) => {
                                    break;
                                }
                                _ => {}
                            }
                        }

                        nt_arc.disconnect();
                        {
                            let mut guard = transport_slot.lock().await;
                            *guard = None;
                        }
                        let _ = status_tx.send("disconnected".to_string());
                    }
                    Err(e) => {
                        let _ = status_tx.send(format!("error:{}", e));
                    }
                }

                if !reconnect_flag.load(Ordering::SeqCst) {
                    break;
                }

                sleep(Duration::from_secs(backoff_secs)).await;
                backoff_secs = (backoff_secs * 2).min(60);
            }
        });

        status_rx
    }

    pub async fn stop(&self) {
        self.should_reconnect.store(false, Ordering::SeqCst);
        let guard = self.active_transport.lock().await;
        if let Some(nt) = guard.as_ref() {
            nt.disconnect();
        }
    }
}

pub fn extract_qr_ref(node: &BinaryNode) -> Option<String> {
    if node.tag == "iq" {
        if let Some(NodeContent::Children(children)) = &node.content {
            for child in children {
                if child.tag == "pair-device" {
                    if let Some(NodeContent::Children(pair_children)) = &child.content {
                        for item in pair_children {
                            if item.tag == "ref" {
                                if let Some(NodeContent::Bytes(b)) = &item.content {
                                    return String::from_utf8(b.clone()).ok();
                                }
                                if let Some(NodeContent::String(s)) = &item.content {
                                    return Some(s.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

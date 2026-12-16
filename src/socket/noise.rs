use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use prost::Message;
use snow::{Builder, TransportState};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message as WsMessage},
    MaybeTlsStream, WebSocketStream,
};

use super::frame::{decode_node, BinaryNode, NodeContent};
use crate::store::sqlite::AuthCredentials;

pub mod wa_proto {
    include!(concat!(env!("OUT_DIR"), "/wa.rs"));
}

const NOISE_PATTERN: &str = "Noise_XX_25519_AESGCM_SHA256";
const WA_HEADER: &[u8] = &[b'W', b'A', 6, 3];

pub type WsWriter = SplitSink<WebSocketStream<MaybeTlsStream<TcpStream>>, WsMessage>;
pub type WsReader = SplitStream<WebSocketStream<MaybeTlsStream<TcpStream>>>;

pub struct NoiseTransport {
    pub writer: Arc<Mutex<WsWriter>>,
    pub transport: Arc<Mutex<TransportState>>,
}

impl NoiseTransport {
    pub async fn connect(
        client_payload: wa_proto::ClientPayload,
        creds: &AuthCredentials,
    ) -> Result<(Self, WsReader), String> {
        let mut req = "wss://web.whatsapp.com/ws/chat"
            .into_client_request()
            .map_err(|e| e.to_string())?;
        req.headers_mut()
            .insert("Origin", "https://web.whatsapp.com".parse().unwrap());

        let (ws, _) = connect_async(req).await.map_err(|e| e.to_string())?;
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
            .ok_or("Socket cerrado")?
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

        Ok((
            Self {
                writer: Arc::new(Mutex::new(writer)),
                transport: Arc::new(Mutex::new(transport)),
            },
            reader,
        ))
    }

    pub async fn send_encrypted(&self, plaintext: &[u8]) -> Result<(), String> {
        let mut ciphertext = vec![0u8; plaintext.len() + 16];
        let len = {
            let mut t = self.transport.lock().await;
            t.write_message(plaintext, &mut ciphertext)
                .map_err(|e| e.to_string())?
        };

        let mut frame = BytesMut::new();
        Self::pack_frame(&ciphertext[..len], &mut frame);
        let mut w = self.writer.lock().await;
        w.send(WsMessage::Binary(frame.to_vec()))
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn decrypt_frame(&self, raw_frame: &[u8]) -> Result<BinaryNode, String> {
        let payload = &raw_frame[3..];
        let mut plaintext = vec![0u8; payload.len()];
        let len = {
            let mut t = self.transport.lock().await;
            t.read_message(payload, &mut plaintext)
                .map_err(|e| e.to_string())?
        };

        let mut buf = Bytes::copy_from_slice(&plaintext[..len]);
        decode_node(&mut buf)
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

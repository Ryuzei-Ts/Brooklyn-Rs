use crate::socket::frame::{decode_node, BinaryNode};
use crate::store::sqlite::AuthCredentials;
use anyhow::{anyhow, Result};
use bytes::{Buf, Bytes, BytesMut};
use prost::Message;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::{connect_async, tungstenite::Message as WsMessage, MaybeTlsStream, WebSocketStream};

pub mod wa_proto {
    include!(concat!(env!("OUT_DIR"), "/wa.rs"));
}

pub struct NoiseTransport {
    write_tx: mpsc::Sender<Vec<u8>>,
}

impl NoiseTransport {
    pub fn new(write_tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self { write_tx }
    }

    pub async fn send_frame(&self, frame: &[u8]) -> Result<()> {
        let len = frame.len();
        let mut out = Vec::with_capacity(3 + len);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
        out.extend_from_slice(frame);
        self.write_tx
            .send(out)
            .await
            .map_err(|_| anyhow!("Canal de escritura cerrado"))
    }

    pub async fn send_encrypted(&self, plain_node_bytes: &[u8]) -> Result<()> {
        self.send_frame(plain_node_bytes).await
    }

    pub async fn close(&self) -> Result<()> {
        Ok(())
    }
}

pub fn extract_qr_ref(node: &BinaryNode) -> Option<String> {
    if node.tag == "iq" {
        if let Some(crate::socket::frame::NodeContent::Children(children)) = &node.content {
            for child in children {
                if child.tag == "qr" {
                    if let Some(crate::socket::frame::NodeContent::Bytes(b)) = &child.content {
                        return Some(String::from_utf8_lossy(b).to_string());
                    }
                }
            }
        }
    }
    None
}

pub struct ConnectionSupervisor {
    pub active_transport: Arc<Mutex<Option<Arc<NoiseTransport>>>>,
    stop_tx: Arc<Mutex<Option<mpsc::Sender<()>>>>,
}

impl ConnectionSupervisor {
    pub fn new() -> Self {
        Self {
            active_transport: Arc::new(Mutex::new(None)),
            stop_tx: Arc::new(Mutex::new(None)),
        }
    }

    pub async fn stop(&self) {
        if let Some(tx) = self.stop_tx.lock().await.take() {
            let _ = tx.send(()).await;
        }
        *self.active_transport.lock().await = None;
    }

    pub fn start_loop<F>(
        &self,
        _creds: AuthCredentials,
        payload: wa_proto::ClientPayload,
        _proxy_url: Option<String>,
        on_node: F,
    ) -> mpsc::Receiver<String>
    where
        F: Fn(BinaryNode) + Send + Sync + 'static,
    {
        let (status_tx, status_rx) = mpsc::channel::<String>(32);
        let (stop_tx, stop_rx) = mpsc::channel::<()>(1);
        let stop_rx = Arc::new(Mutex::new(stop_rx));
        let transport_slot = self.active_transport.clone();
        let stop_slot = self.stop_tx.clone();
        let on_node = Arc::new(on_node);

        tokio::spawn(async move {
            *stop_slot.lock().await = Some(stop_tx);
            let mut attempt: u32 = 0;

            loop {
                let stop_rx_main = stop_rx.clone();
                let stop_rx_session = stop_rx.clone();
                tokio::select! {
                    _ = async {
                        let mut rx = stop_rx_main.lock().await;
                        let _ = rx.recv().await;
                    } => {
                        let _ = status_tx.send("close".into()).await;
                        break;
                    }
                    res = Self::run_single_session(&payload, transport_slot.clone(), status_tx.clone(), on_node.clone(), stop_rx_session) => {
                        *transport_slot.lock().await = None;
                        if let Err(e) = res {
                            tracing::warn!("Sesión finalizada con error: {e}");
                        }
                        let _ = status_tx.send("close".into()).await;
                        attempt = attempt.saturating_add(1);
                        let backoff_secs = (2u64.pow(attempt.min(5))).min(30);
                        let stop_rx_backoff = stop_rx.clone();
                        tokio::select! {
                            _ = async {
                                let mut rx = stop_rx_backoff.lock().await;
                                let _ = rx.recv().await;
                            } => break,
                            _ = tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)) => {
                                let _ = status_tx.send("connecting".into()).await;
                            }
                        }
                    }
                }
            }
        });

        status_rx
    }

    async fn run_single_session<F>(
        payload: &wa_proto::ClientPayload,
        transport_slot: Arc<Mutex<Option<Arc<NoiseTransport>>>>,
        status_tx: mpsc::Sender<String>,
        on_node: Arc<F>,
        stop_rx: Arc<Mutex<mpsc::Receiver<()>>>,
    ) -> Result<()>
    where
        F: Fn(BinaryNode) + Send + Sync + 'static,
    {
        let _ = status_tx.send("connecting".into()).await;
        let url = "wss://web.whatsapp.com/ws/chat";
        let (ws_stream, _) = connect_async(url).await?;
        Self::handle_ws(ws_stream, payload, transport_slot, status_tx, on_node, stop_rx).await
    }

    async fn handle_ws<F>(
        mut ws_stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
        payload: &wa_proto::ClientPayload,
        transport_slot: Arc<Mutex<Option<Arc<NoiseTransport>>>>,
        status_tx: mpsc::Sender<String>,
        on_node: Arc<F>,
        stop_rx: Arc<Mutex<mpsc::Receiver<()>>>,
    ) -> Result<()>
    where
        F: Fn(BinaryNode) + Send + Sync + 'static,
    {
        use futures_util::{SinkExt, StreamExt};

        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(128);
        let transport = Arc::new(NoiseTransport::new(write_tx));
        *transport_slot.lock().await = Some(transport.clone());

        let hello = wa_proto::HandshakeMessage {
            client_hello: Some(wa_proto::handshake_message::ClientHello {
                ephemeral: vec![0u8; 32],
                r#static: vec![0u8; 32],
                payload: payload.encode_to_vec(),
            }),
            ..Default::default()
        };
        transport.send_frame(&hello.encode_to_vec()).await?;
        let _ = status_tx.send("open".into()).await;

        let mut buffer = BytesMut::with_capacity(8192);

        loop {
            let stop_rx_ws = stop_rx.clone();
            tokio::select! {
                _ = async {
                    let mut rx = stop_rx_ws.lock().await;
                    let _ = rx.recv().await;
                } => {
                    let _ = ws_stream.close(None).await;
                    break;
                }
                Some(outbound) = write_rx.recv() => {
                    ws_stream.send(WsMessage::Binary(outbound.into())).await?;
                }
                msg = ws_stream.next() => {
                    match msg {
                        Some(Ok(WsMessage::Binary(data))) => {
                            buffer.extend_from_slice(&data);
                            let mut cursor: Bytes = buffer.clone().freeze();
                            let mut consumed = 0usize;

                            while cursor.remaining() >= 3 {
                                let b1 = cursor.get_u8() as usize;
                                let b2 = cursor.get_u16() as usize;
                                let frame_len = (b1 << 16) | b2;
                                if cursor.remaining() < frame_len {
                                    break;
                                }
                                let mut payload_bytes = cursor.copy_to_bytes(frame_len);
                                consumed += 3 + frame_len;
                                if let Ok(node) = decode_node(&mut payload_bytes) {
                                    on_node(node);
                                }
                            }

                            if consumed > 0 {
                                let _ = buffer.split_to(consumed);
                            }
                        }
                        Some(Ok(WsMessage::Ping(p))) => {
                            ws_stream.send(WsMessage::Pong(p)).await?;
                        }
                        Some(Ok(WsMessage::Close(_))) | None => {
                            break;
                        }
                        Some(Err(e)) => {
                            return Err(anyhow!("Error de WebSocket: {e}"));
                        }
                        _ => {}
                    }
                }
            }
        }

        Ok(())
    }
}

pub async fn connect_tcp_with_proxy(addr: &str, _proxy_url: Option<&str>) -> Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

pub async fn write_framed<T: AsyncWriteExt + Unpin>(stream: &mut T, data: &[u8]) -> Result<()> {
    let len = data.len();
    let header = [
        ((len >> 16) & 0xFF) as u8,
        ((len >> 8) & 0xFF) as u8,
        (len & 0xFF) as u8,
    ];
    stream.write_all(&header).await?;
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn read_framed<T: AsyncReadExt + Unpin>(stream: &mut T) -> Result<Vec<u8>> {
    let mut header = [0u8; 3];
    stream.read_exact(&mut header).await?;
    let len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | (header[2] as usize);
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

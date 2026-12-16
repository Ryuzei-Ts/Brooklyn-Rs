use crate::socket::frame::{decode_node, BinaryNode};
use crate::store::sqlite::AuthCredentials;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Result};
use bytes::{Buf, Bytes, BytesMut};
use hkdf::Hkdf;
use prost::Message;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, http::HeaderValue, Message as WsMessage},
    MaybeTlsStream, WebSocketStream,
};
use x25519_dalek::{PublicKey, StaticSecret};

pub mod wa_proto {
    include!(concat!(env!("OUT_DIR"), "/wa.rs"));
}

const NOISE_PROTOCOL_NAME: &[u8] = b"Noise_XX_25519_AESGCM_SHA256\x00\x00\x00\x00";
const WA_MAGIC_HEADER: [u8; 4] = [b'W', b'A', 6, 3];

struct NoiseHandshakeState {
    hash: [u8; 32],
    salt: [u8; 32],
    enc_key: [u8; 32],
    dec_key: [u8; 32],
    write_counter: u64,
    read_counter: u64,
}

impl NoiseHandshakeState {
    fn new(prologue: &[u8]) -> Self {
        let mut hash = [0u8; 32];
        hash.copy_from_slice(NOISE_PROTOCOL_NAME);
        let mut state = Self {
            hash,
            salt: hash,
            enc_key: hash,
            dec_key: hash,
            write_counter: 0,
            read_counter: 0,
        };
        state.authenticate(prologue);
        state
    }

    fn authenticate(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.hash);
        hasher.update(data);
        self.hash = hasher.finalize().into();
    }

    fn mix_key(&mut self, input_key_material: &[u8]) {
        let hk = Hkdf::<Sha256>::new(Some(&self.salt), input_key_material);
        let mut okm = [0u8; 64];
        hk.expand(&[], &mut okm).expect("HKDF expand 64 bytes");
        self.salt.copy_from_slice(&okm[..32]);
        self.enc_key.copy_from_slice(&okm[32..64]);
        self.dec_key.copy_from_slice(&okm[32..64]);
        self.write_counter = 0;
        self.read_counter = 0;
    }

    fn make_iv(counter: u64) -> [u8; 12] {
        let mut iv = [0u8; 12];
        iv[4..12].copy_from_slice(&counter.to_be_bytes());
        iv
    }

    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new_from_slice(&self.enc_key)
            .map_err(|e| anyhow!("Error clave AES-GCM: {e}"))?;
        let iv = Self::make_iv(self.write_counter);
        self.write_counter += 1;
        let nonce = Nonce::from_slice(&iv);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &self.hash,
                },
            )
            .map_err(|e| anyhow!("Error cifrando handshake: {e}"))?;
        self.authenticate(&ciphertext);
        Ok(ciphertext)
    }

    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new_from_slice(&self.dec_key)
            .map_err(|e| anyhow!("Error clave AES-GCM: {e}"))?;
        let iv = Self::make_iv(self.read_counter);
        self.read_counter += 1;
        let nonce = Nonce::from_slice(&iv);
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &self.hash,
                },
            )
            .map_err(|e| anyhow!("Error descifrando handshake: {e}"))?;
        self.authenticate(ciphertext);
        Ok(plaintext)
    }

    fn finish(self) -> Result<(Aes256Gcm, Aes256Gcm)> {
        let hk = Hkdf::<Sha256>::new(Some(&self.salt), &[]);
        let mut okm = [0u8; 64];
        hk.expand(&[], &mut okm)
            .map_err(|e| anyhow!("Error HKDF finish: {e}"))?;
        let write_cipher = Aes256Gcm::new_from_slice(&okm[..32])
            .map_err(|e| anyhow!("Error write cipher: {e}"))?;
        let read_cipher = Aes256Gcm::new_from_slice(&okm[32..64])
            .map_err(|e| anyhow!("Error read cipher: {e}"))?;
        Ok((write_cipher, read_cipher))
    }
}

pub struct NoiseTransport {
    write_tx: mpsc::Sender<Vec<u8>>,
    write_cipher: Mutex<Option<Aes256Gcm>>,
    write_counter: AtomicU64,
}

impl NoiseTransport {
    pub fn new(write_tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            write_tx,
            write_cipher: Mutex::new(None),
            write_counter: AtomicU64::new(0),
        }
    }

    pub async fn set_write_cipher(&self, cipher: Aes256Gcm) {
        *self.write_cipher.lock().await = Some(cipher);
        self.write_counter.store(0, Ordering::SeqCst);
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
        let guard = self.write_cipher.lock().await;
        if let Some(cipher) = guard.as_ref() {
            let count = self.write_counter.fetch_add(1, Ordering::SeqCst);
            let iv = NoiseHandshakeState::make_iv(count);
            let nonce = Nonce::from_slice(&iv);
            let ciphertext = cipher
                .encrypt(nonce, plain_node_bytes)
                .map_err(|e| anyhow!("Error cifrando nodo saliente: {e}"))?;
            drop(guard);
            self.send_frame(&ciphertext).await
        } else {
            drop(guard);
            self.send_frame(plain_node_bytes).await
        }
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
        creds: AuthCredentials,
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
                    res = Self::run_single_session(&creds, &payload, transport_slot.clone(), status_tx.clone(), on_node.clone(), stop_rx_session) => {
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
        creds: &AuthCredentials,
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
        let mut req = "wss://web.whatsapp.com/ws/chat".into_client_request()?;
        req.headers_mut().insert(
            "Origin",
            HeaderValue::from_static("https://web.whatsapp.com"),
        );
        req.headers_mut().insert(
            "User-Agent",
            HeaderValue::from_static(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
            ),
        );
        let (ws_stream, _) = connect_async(req).await?;
        Self::handle_ws(
            ws_stream,
            creds,
            payload,
            transport_slot,
            status_tx,
            on_node,
            stop_rx,
        )
        .await
    }

    async fn read_next_frame(
        ws_stream: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
        buffer: &mut BytesMut,
    ) -> Result<Vec<u8>> {
        use futures_util::{SinkExt, StreamExt};

        loop {
            if buffer.len() >= 3 {
                let frame_len = ((buffer[0] as usize) << 16)
                    | ((buffer[1] as usize) << 8)
                    | (buffer[2] as usize);
                if buffer.len() >= 3 + frame_len {
                    let _ = buffer.split_to(3);
                    return Ok(buffer.split_to(frame_len).to_vec());
                }
            }

            match ws_stream.next().await {
                Some(Ok(WsMessage::Binary(data))) => {
                    buffer.extend_from_slice(&data);
                }
                Some(Ok(WsMessage::Ping(p))) => {
                    ws_stream.send(WsMessage::Pong(p)).await?;
                }
                Some(Ok(WsMessage::Close(_))) | None => {
                    return Err(anyhow!("WebSocket cerrado durante el handshake"));
                }
                Some(Err(e)) => {
                    return Err(anyhow!("Error de WebSocket en handshake: {e}"));
                }
                _ => {}
            }
        }
    }

    async fn handle_ws<F>(
        mut ws_stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
        creds: &AuthCredentials,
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

        let mut buffer = BytesMut::with_capacity(8192);

        // 1. Inicializar estado Noise XX y clave efímera X25519
        let mut noise = NoiseHandshakeState::new(&WA_MAGIC_HEADER);
        let ephemeral_secret = StaticSecret::random_from_rng(OsRng);
        let ephemeral_public = PublicKey::from(&ephemeral_secret);
        noise.authenticate(ephemeral_public.as_bytes());

        let hello = wa_proto::HandshakeMessage {
            client_hello: Some(wa_proto::handshake_message::ClientHello {
                ephemeral: ephemeral_public.as_bytes().to_vec(),
                r#static: vec![],
                payload: vec![],
            }),
            ..Default::default()
        };
        let hello_bytes = hello.encode_to_vec();
        let len = hello_bytes.len();
        let mut first_packet = Vec::with_capacity(WA_MAGIC_HEADER.len() + 3 + len);
        first_packet.extend_from_slice(&WA_MAGIC_HEADER);
        first_packet.push(((len >> 16) & 0xFF) as u8);
        first_packet.push(((len >> 8) & 0xFF) as u8);
        first_packet.push((len & 0xFF) as u8);
        first_packet.extend_from_slice(&hello_bytes);
        ws_stream.send(WsMessage::Binary(first_packet.into())).await?;

        // 2. Leer ServerHello y ejecutar DH (ee, es, se)
        let server_frame = Self::read_next_frame(&mut ws_stream, &mut buffer).await?;
        let server_msg = wa_proto::HandshakeMessage::decode(server_frame.as_slice())
            .map_err(|e| anyhow!("Error decodificando ServerHello: {e}"))?;
        let server_hello = server_msg
            .server_hello
            .ok_or_else(|| anyhow!("Respuesta sin ServerHello"))?;

        if server_hello.ephemeral.len() != 32 {
            return Err(anyhow!("ServerHello ephemeral inválido"));
        }
        let mut server_eph_arr = [0u8; 32];
        server_eph_arr.copy_from_slice(&server_hello.ephemeral);
        let server_ephemeral = PublicKey::from(server_eph_arr);

        noise.authenticate(server_ephemeral.as_bytes());
        let shared_ee = ephemeral_secret.diffie_hellman(&server_ephemeral);
        noise.mix_key(shared_ee.as_bytes());

        let decrypted_static = noise.decrypt(&server_hello.r#static)?;
        if decrypted_static.len() != 32 {
            return Err(anyhow!("Server static key inválida"));
        }
        let mut server_static_arr = [0u8; 32];
        server_static_arr.copy_from_slice(&decrypted_static);
        let server_static = PublicKey::from(server_static_arr);

        let shared_es = ephemeral_secret.diffie_hellman(&server_static);
        noise.mix_key(shared_es.as_bytes());

        let _cert_payload = noise.decrypt(&server_hello.payload)?;

        // 3. Cifrar nuestra clave estática Noise + ClientPayload y enviar ClientFinish
        let mut static_priv_arr = [0u8; 32];
        if creds.noise_private.len() == 32 {
            static_priv_arr.copy_from_slice(&creds.noise_private);
        }
        let static_secret = StaticSecret::from(static_priv_arr);
        let static_public = PublicKey::from(&static_secret);

        let encrypted_static = noise.encrypt(static_public.as_bytes())?;
        let shared_se = static_secret.diffie_hellman(&server_ephemeral);
        noise.mix_key(shared_se.as_bytes());

        let encrypted_payload = noise.encrypt(&payload.encode_to_vec())?;
        let client_finish = wa_proto::HandshakeMessage {
            client_finish: Some(wa_proto::handshake_message::ClientFinish {
                r#static: encrypted_static,
                payload: encrypted_payload,
            }),
            ..Default::default()
        };
        let finish_bytes = client_finish.encode_to_vec();
        let flen = finish_bytes.len();
        let mut finish_packet = Vec::with_capacity(3 + flen);
        finish_packet.push(((flen >> 16) & 0xFF) as u8);
        finish_packet.push(((flen >> 8) & 0xFF) as u8);
        finish_packet.push((flen & 0xFF) as u8);
        finish_packet.extend_from_slice(&finish_bytes);
        ws_stream
            .send(WsMessage::Binary(finish_packet.into()))
            .await?;

        // 4. Activar cifrado de transporte AES-256-GCM
        let (write_cipher, read_cipher) = noise.finish()?;
        let mut read_counter: u64 = 0;

        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(128);
        let transport = Arc::new(NoiseTransport::new(write_tx));
        transport.set_write_cipher(write_cipher).await;
        *transport_slot.lock().await = Some(transport.clone());

        let _ = status_tx.send("open".into()).await;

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
                                let cipher_bytes = cursor.copy_to_bytes(frame_len);
                                consumed += 3 + frame_len;

                                let iv = NoiseHandshakeState::make_iv(read_counter);
                                read_counter += 1;
                                let nonce = Nonce::from_slice(&iv);

                                if let Ok(plain_vec) = read_cipher.decrypt(nonce, cipher_bytes.as_ref()) {
                                    let mut payload_bytes = Bytes::from(plain_vec);
                                    if let Ok(node) = decode_node(&mut payload_bytes) {
                                        on_node(node);
                                    }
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

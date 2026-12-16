pub mod socket;
pub mod store;

use bytes::BytesMut;
use futures_util::StreamExt;
use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ErrorStrategy, ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use socket::frame::{encode_node, BinaryNode, NodeContent};
use socket::noise::{extract_qr_ref, wa_proto, NoiseTransport};
use std::collections::HashMap;
use std::sync::Arc;
use store::sqlite::SessionStore;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message as WsMessage;

#[napi]
pub struct BrooklynClient {
    session_name: String,
    transport: Arc<Mutex<Option<NoiseTransport>>>,
    store: Arc<SessionStore>,
}

#[napi]
impl BrooklynClient {
    #[napi(constructor)]
    pub fn new(session_name: String) -> Result<Self> {
        let db_path = format!("{}.db", session_name);
        let store = SessionStore::new(&db_path).map_err(Error::from_reason)?;
        Ok(Self {
            session_name,
            transport: Arc::new(Mutex::new(None)),
            store: Arc::new(store),
        })
    }

    #[napi]
    pub async fn connect(
        &self,
        #[napi(ts_arg_type = "(err: Error | null, event: string) => void")] callback: JsFunction,
    ) -> Result<()> {
        let tsfn: ThreadsafeFunction<String, ErrorStrategy::CalleeHandled> =
            callback.create_threadsafe_function(0, |ctx| Ok(vec![ctx.value]))?;

        let transport_arc = self.transport.clone();
        let store_arc = self.store.clone();
        let session = self.session_name.clone();

        tokio::spawn(async move {
            let creds = match store_arc.load_or_create_creds() {
                Ok(c) => c,
                Err(e) => {
                    tsfn.call(
                        Ok(format!("{{\"event\":\"error\",\"message\":\"{}\"}}", e)),
                        ThreadsafeFunctionCallMode::NonBlocking,
                    );
                    return;
                }
            };

            let payload = wa_proto::ClientPayload {
                passive: false,
                push_name: session.clone(),
                connect_type: 1,
                connect_reason: 1,
                ..Default::default()
            };

            match NoiseTransport::connect(payload, &creds).await {
                Ok((nt, mut reader)) => {
                    {
                        let mut guard = transport_arc.lock().await;
                        *guard = Some(nt);
                    }

                    tsfn.call(
                        Ok(format!("{{\"event\":\"connected\",\"session\":\"{}\"}}", session)),
                        ThreadsafeFunctionCallMode::NonBlocking,
                    );

                    while let Some(msg_res) = reader.next().await {
                        if let Ok(WsMessage::Binary(raw)) = msg_res {
                            let guard = transport_arc.lock().await;
                            if let Some(t) = guard.as_ref() {
                                if let Ok(node) = t.decrypt_frame(&raw).await {
                                    if let Some(qr_ref) = extract_qr_ref(&node) {
                                        let qr_data = NoiseTransport::build_qr_string(&qr_ref, &creds);
                                        tsfn.call(
                                            Ok(format!(
                                                "{{\"event\":\"qr\",\"data\":\"{}\"}}",
                                                qr_data
                                            )),
                                            ThreadsafeFunctionCallMode::NonBlocking,
                                        );
                                    } else {
                                        tsfn.call(
                                            Ok(format!(
                                                "{{\"event\":\"node\",\"tag\":\"{}\"}}",
                                                node.tag
                                            )),
                                            ThreadsafeFunctionCallMode::NonBlocking,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    tsfn.call(
                        Ok(format!("{{\"event\":\"error\",\"message\":\"{}\"}}", e)),
                        ThreadsafeFunctionCallMode::NonBlocking,
                    );
                }
            }
        });

        Ok(())
    }

    #[napi]
    pub async fn send_raw_node(&self, tag: String, to: String, content: String) -> Result<()> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("Socket no conectado"))?;

        let mut attrs = HashMap::new();
        attrs.insert("to".to_string(), to);
        attrs.insert("type".to_string(), "text".to_string());

        let node = BinaryNode {
            tag,
            attrs,
            content: Some(NodeContent::String(content)),
        };

        let mut buf = BytesMut::new();
        encode_node(&node, &mut buf);

        nt.send_encrypted(&buf).await.map_err(Error::from_reason)
    }
}

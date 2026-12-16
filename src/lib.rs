pub mod socket;

use bytes::BytesMut;
use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ErrorStrategy, ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use socket::frame::{encode_node, BinaryNode, NodeContent};
use socket::noise::{wa_proto, NoiseSocket};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;

#[napi]
pub struct BrooklynClient {
    session_name: String,
    socket: Arc<Mutex<Option<NoiseSocket>>>,
}

#[napi]
impl BrooklynClient {
    #[napi(constructor)]
    pub fn new(session_name: String) -> Self {
        Self {
            session_name,
            socket: Arc::new(Mutex::new(None)),
        }
    }

    #[napi]
    pub async fn connect(
        &self,
        #[napi(ts_arg_type = "(err: Error | null, event: string) => void")] callback: JsFunction,
    ) -> Result<()> {
        let tsfn: ThreadsafeFunction<String, ErrorStrategy::CalleeHandled> =
            callback.create_threadsafe_function(0, |ctx| Ok(vec![ctx.value]))?;

        let socket_arc = self.socket.clone();
        let session = self.session_name.clone();

        tokio::spawn(async move {
            let payload = wa_proto::ClientPayload {
                passive: false,
                push_name: session.clone(),
                connect_type: 1,
                connect_reason: 1,
                ..Default::default()
            };

            match NoiseSocket::connect(payload).await {
                Ok(sock) => {
                    let mut guard = socket_arc.lock().await;
                    *guard = Some(sock);
                    tsfn.call(
                        Ok(format!("{{\"event\":\"connected\",\"session\":\"{}\"}}", session)),
                        ThreadsafeFunctionCallMode::NonBlocking,
                    );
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
        let mut guard = self.socket.lock().await;
        let sock = guard
            .as_mut()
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

        sock.send_encrypted(&buf)
            .await
            .map_err(Error::from_reason)
    }
}

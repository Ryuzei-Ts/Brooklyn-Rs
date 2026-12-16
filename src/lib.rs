pub mod auth;
pub mod crypto;
pub mod features;
pub mod socket;
pub mod store;

use auth::pairing::{encode_qr_payload, generate_pairing_code_request};
use features::groups::{
    group_create, group_invite_code, group_participants_update, send_presence_update,
};
use features::interactive::{build_native_buttons_message, encode_proto_padded, ButtonItem};
use features::moderation::{check_number_exists, report_user_or_message, update_block_status};
use features::newsletter::{
    newsletter_fetch_messages, newsletter_follow, newsletter_react, newsletter_send_text,
    newsletter_unfollow,
};
use futures_util::StreamExt;
use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ErrorStrategy, ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use socket::frame::{encode_node, BinaryNode, NodeContent};
use socket::iq::IqManager;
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
    iq: Arc<IqManager>,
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
            iq: Arc::new(IqManager::new()),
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
        let iq_arc = self.iq.clone();
        let store_arc = self.store.clone();
        let session = self.session_name.clone();

        tokio::spawn(async move {
            let creds = match store_arc.load_or_create_creds() {
                Ok(c) => c,
                Err(e) => {
                    tsfn.call(
                        Ok(serde_json::json!({"event": "error", "message": e}).to_string()),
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
                        Ok(serde_json::json!({"event": "open", "session": session}).to_string()),
                        ThreadsafeFunctionCallMode::NonBlocking,
                    );

                    while let Some(msg_res) = reader.next().await {
                        if let Ok(WsMessage::Binary(raw)) = msg_res {
                            let guard = transport_arc.lock().await;
                            if let Some(t) = guard.as_ref() {
                                if let Ok(node) = t.decrypt_frame(&raw).await {
                                    if iq_arc.resolve(node.clone()).await {
                                        continue;
                                    }

                                    if let Some(qr_ref) = extract_qr_ref(&node) {
                                        let qr_data = encode_qr_payload(&qr_ref, &creds);
                                        tsfn.call(
                                            Ok(serde_json::json!({"event": "qr", "qr": qr_data})
                                                .to_string()),
                                            ThreadsafeFunctionCallMode::NonBlocking,
                                        );
                                    } else {
                                        tsfn.call(
                                            Ok(serde_json::json!({
                                                "event": "node",
                                                "tag": node.tag,
                                                "attrs": node.attrs
                                            })
                                            .to_string()),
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
                        Ok(serde_json::json!({"event": "error", "message": e}).to_string()),
                        ThreadsafeFunctionCallMode::NonBlocking,
                    );
                }
            }
        });

        Ok(())
    }

    #[napi]
    pub async fn request_pairing_code(&self, phone_number: String) -> Result<String> {
        let creds = self.store.load_or_create_creds().map_err(Error::from_reason)?;
        let (code, node) =
            generate_pairing_code_request(&phone_number, &creds).map_err(Error::from_reason)?;

        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        self.iq
            .query(nt, node, 15)
            .await
            .map_err(Error::from_reason)?;

        Ok(code)
    }

    #[napi]
    pub async fn send_buttons(
        &self,
        jid: String,
        title: String,
        body: String,
        footer: String,
        buttons_json: String,
    ) -> Result<String> {
        let raw_btns: Vec<serde_json::Value> =
            serde_json::from_str(&buttons_json).map_err(|e| Error::from_reason(e.to_string()))?;

        let buttons: Vec<ButtonItem> = raw_btns
            .into_iter()
            .map(|v| ButtonItem {
                button_type: v["type"].as_str().unwrap_or("reply").to_string(),
                display_text: v["text"].as_str().unwrap_or("").to_string(),
                id: v["id"].as_str().map(|s| s.to_string()),
                url: v["url"].as_str().map(|s| s.to_string()),
                copy_code: v["copyCode"].as_str().map(|s| s.to_string()),
                phone_number: v["phoneNumber"].as_str().map(|s| s.to_string()),
            })
            .collect();

        let (proto_msg, mut extra_nodes) =
            build_native_buttons_message(&title, &body, &footer, buttons);
        let payload = encode_proto_padded(&proto_msg);
        let msg_id = IqManager::generate_id();

        let mut enc_attrs = HashMap::new();
        enc_attrs.insert("v".into(), "2".into());
        enc_attrs.insert("type".into(), "msg".into());

        let mut children = vec![BinaryNode {
            tag: "enc".into(),
            attrs: enc_attrs,
            content: Some(NodeContent::Bytes(payload)),
        }];
        children.append(&mut extra_nodes);

        let mut msg_attrs = HashMap::new();
        msg_attrs.insert("to".into(), jid);
        msg_attrs.insert("type".into(), "text".into());
        msg_attrs.insert("id".into(), msg_id.clone());

        let node = BinaryNode {
            tag: "message".into(),
            attrs: msg_attrs,
            content: Some(NodeContent::Children(children)),
        };

        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        let mut buf = bytes::BytesMut::new();
        encode_node(&node, &mut buf);
        nt.send_encrypted(&buf).await.map_err(Error::from_reason)?;

        Ok(msg_id)
    }

    #[napi]
    pub async fn report_user(
        &self,
        target_jid: String,
        message_id: Option<String>,
        spam_flow: Option<String>,
    ) -> Result<bool> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        let flow = spam_flow.unwrap_or_else(|| "MessageMenu".to_string());
        report_user_or_message(&self.iq, nt, &target_jid, message_id.as_deref(), None, &flow)
            .await
            .map_err(Error::from_reason)?;

        Ok(true)
    }

    #[napi]
    pub async fn block_user(&self, target_jid: String, block: bool) -> Result<bool> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        update_block_status(&self.iq, nt, &target_jid, block)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }

    #[napi]
    pub async fn on_whatsapp(&self, phone_number: String) -> Result<String> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        let res = check_number_exists(&self.iq, nt, &phone_number)
            .await
            .map_err(Error::from_reason)?;

        Ok(serde_json::json!({"tag": res.tag, "attrs": res.attrs}).to_string())
    }

    #[napi]
    pub async fn newsletter_follow(&self, newsletter_jid: String) -> Result<bool> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        newsletter_follow(&self.iq, nt, &newsletter_jid)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }

    #[napi]
    pub async fn newsletter_unfollow(&self, newsletter_jid: String) -> Result<bool> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        newsletter_unfollow(&self.iq, nt, &newsletter_jid)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }

    #[napi]
    pub async fn newsletter_send_text(&self, newsletter_jid: String, text: String) -> Result<String> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        newsletter_send_text(nt, &newsletter_jid, &text)
            .await
            .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn newsletter_react(
        &self,
        newsletter_jid: String,
        server_msg_id: String,
        emoji: String,
    ) -> Result<bool> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        newsletter_react(nt, &newsletter_jid, &server_msg_id, &emoji)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }

    #[napi]
    pub async fn newsletter_fetch_messages(
        &self,
        newsletter_jid: String,
        count: u32,
    ) -> Result<String> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        let res = newsletter_fetch_messages(&self.iq, nt, &newsletter_jid, count)
            .await
            .map_err(Error::from_reason)?;
        Ok(serde_json::json!({"tag": res.tag, "attrs": res.attrs}).to_string())
    }

    #[napi]
    pub async fn group_create(
        &self,
        subject: String,
        participants: Vec<String>,
    ) -> Result<String> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        let res = group_create(&self.iq, nt, &subject, participants)
            .await
            .map_err(Error::from_reason)?;
        Ok(serde_json::json!({"tag": res.tag, "attrs": res.attrs}).to_string())
    }

    #[napi]
    pub async fn group_participants_update(
        &self,
        group_jid: String,
        participants: Vec<String>,
        action: String,
    ) -> Result<bool> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        group_participants_update(&self.iq, nt, &group_jid, participants, &action)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }

    #[napi]
    pub async fn group_invite_code(&self, group_jid: String) -> Result<String> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        let res = group_invite_code(&self.iq, nt, &group_jid)
            .await
            .map_err(Error::from_reason)?;
        Ok(serde_json::json!({"tag": res.tag, "attrs": res.attrs}).to_string())
    }

    #[napi]
    pub async fn send_presence_update(&self, jid: String, presence_type: String) -> Result<bool> {
        let guard = self.transport.lock().await;
        let nt = guard
            .as_ref()
            .ok_or_else(|| Error::from_reason("No conectado"))?;

        send_presence_update(nt, &jid, &presence_type)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }
}

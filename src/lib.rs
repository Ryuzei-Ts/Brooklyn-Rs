pub mod auth;
pub mod crypto;
pub mod features;
pub mod socket;
pub mod store;

use auth::linking::{handle_pair_device_sign, upload_pre_keys};
use auth::pairing::{encode_qr_payload, generate_pairing_code_request};
use crypto::media_crypto::MediaType;
use crypto::signal::SignalProtocolStore;
use features::groups::{
    group_create, group_invite_code, group_participants_update, send_presence_update,
};
use features::interactive::{build_native_buttons_message, ButtonItem};
use features::media_cdn::MediaCdnClient;
use features::messages_full::{
    build_context_info, now_unix, send_encrypted_proto_message, send_receipt_ack,
    unwrap_and_unpad_proto, wrap_view_once,
};
use features::moderation::{check_number_exists, report_user_or_message, update_block_status};
use features::newsletter::{
    newsletter_fetch_messages, newsletter_follow, newsletter_react, newsletter_send_text,
    newsletter_unfollow,
};
use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ErrorStrategy, ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use socket::frame::NodeContent;
use socket::iq::IqManager;
use socket::noise::{extract_qr_ref, wa_proto, ConnectionSupervisor, NoiseTransport};
use std::sync::Arc;
use store::sqlite::{AuthCredentials, SessionStore};
use tokio::sync::Mutex;

#[napi]
pub struct BrooklynClient {
    session_name: String,
    proxy_url: Option<String>,
    supervisor: Arc<ConnectionSupervisor>,
    iq: Arc<IqManager>,
    store: Arc<SessionStore>,
    creds: Arc<Mutex<AuthCredentials>>,
    signal: Arc<Mutex<SignalProtocolStore>>,
    cdn: Arc<MediaCdnClient>,
}

#[napi]
impl BrooklynClient {
    #[napi(constructor)]
    pub fn new(session_name: String, proxy_url: Option<String>) -> Result<Self> {
        let db_path = format!("{}.db", session_name);
        let store = SessionStore::new(&db_path).map_err(Error::from_reason)?;
        let creds = store.load_or_create_creds().map_err(Error::from_reason)?;
        let signal = store
            .load_signal_store(&creds)
            .map_err(Error::from_reason)?;

        Ok(Self {
            session_name,
            proxy_url,
            supervisor: Arc::new(ConnectionSupervisor::new()),
            iq: Arc::new(IqManager::new()),
            store: Arc::new(store),
            creds: Arc::new(Mutex::new(creds)),
            signal: Arc::new(Mutex::new(signal)),
            cdn: Arc::new(MediaCdnClient::new()),
        })
    }

    #[napi]
    pub async fn connect(
        &self,
        #[napi(ts_arg_type = "(err: Error | null, event: string) => void")] callback: JsFunction,
    ) -> Result<()> {
        let tsfn: ThreadsafeFunction<String, ErrorStrategy::CalleeHandled> =
            callback.create_threadsafe_function(0, |ctx| Ok(vec![ctx.value]))?;

        let creds_snapshot = self.creds.lock().await.clone();
        let is_registered = creds_snapshot.me_jid.is_some();

        let payload = wa_proto::ClientPayload {
            passive: is_registered,
            push_name: self.session_name.clone(),
            connect_type: 1,
            connect_reason: 1,
            user_agent: Some(wa_proto::client_payload::UserAgent {
                platform: 14,
                app_version: Some(wa_proto::client_payload::user_agent::AppVersion {
                    primary: 2,
                    secondary: 2413,
                    tertiary: 51,
                }),
                os_version: "0.1".into(),
                manufacturer: "".into(),
                device: "Desktop".into(),
                release_channel: "RELEASE".into(),
                locale_language_iso6391: "es".into(),
                locale_country_iso31661_alpha2: "MX".into(),
                ..Default::default()
            }),
            web_info: Some(wa_proto::client_payload::WebInfo {
                web_sub_platform: 0,
                ..Default::default()
            }),
            ..Default::default()
        };

        let iq_clone = self.iq.clone();
        let store_clone = self.store.clone();
        let creds_arc = self.creds.clone();
        let signal_arc = self.signal.clone();
        let transport_slot = self.supervisor.active_transport.clone();
        let tsfn_node = tsfn.clone();

        let mut status_rx = self.supervisor.start_loop(
            creds_snapshot.clone(),
            payload,
            self.proxy_url.clone(),
            move |node| {
                if iq_clone.resolve(node.clone()) {
                    return;
                }

                if let Some(qr_ref) = extract_qr_ref(&node) {
                    let qr_data = encode_qr_payload(&qr_ref, &creds_snapshot);
                    tsfn_node.call(
                        Ok(serde_json::json!({"event": "connection.update", "qr": qr_data})
                            .to_string()),
                        ThreadsafeFunctionCallMode::NonBlocking,
                    );
                    return;
                }

                let transport_slot_inner = transport_slot.clone();
                let store_inner = store_clone.clone();
                let creds_inner = creds_arc.clone();
                let signal_inner = signal_arc.clone();
                let iq_inner = iq_clone.clone();
                let tsfn_inner = tsfn_node.clone();

                tokio::spawn(async move {
                    if node.tag == "iq" {
                        if let Some(NodeContent::Children(children)) = &node.content {
                            if children.iter().any(|c| c.tag == "pair-device-sign") {
                                let guard = transport_slot_inner.lock().await;
                                if let Some(nt) = guard.as_ref() {
                                    let mut c_guard = creds_inner.lock().await;
                                    if let Ok(jid) = handle_pair_device_sign(
                                        nt,
                                        &store_inner,
                                        &mut c_guard,
                                        &node,
                                    )
                                    .await
                                    {
                                        let sig_guard = signal_inner.lock().await;
                                        let _ = upload_pre_keys(&iq_inner, nt, &sig_guard).await;
                                        tsfn_inner.call(
                                            Ok(serde_json::json!({
                                                "event": "connection.update",
                                                "connection": "open",
                                                "jid": jid
                                            })
                                            .to_string()),
                                            ThreadsafeFunctionCallMode::NonBlocking,
                                        );
                                    }
                                }
                                return;
                            }
                        }
                    }

                    if node.tag == "message" {
                        let from = node.attrs.get("from").cloned().unwrap_or_default();
                        let msg_id = node.attrs.get("id").cloned().unwrap_or_default();
                        let participant = node.attrs.get("participant").cloned();
                        let sender = participant.clone().unwrap_or_else(|| from.clone());

                        {
                            let guard = transport_slot_inner.lock().await;
                            if let Some(nt) = guard.as_ref() {
                                let _ = send_receipt_ack(
                                    nt,
                                    &from,
                                    &msg_id,
                                    participant.as_deref(),
                                    None,
                                )
                                .await;
                            }
                        }

                        if let Some(NodeContent::Children(children)) = &node.content {
                            for child in children {
                                if child.tag == "enc" {
                                    let enc_type = child
                                        .attrs
                                        .get("type")
                                        .cloned()
                                        .unwrap_or_else(|| "msg".into());
                                    if let Some(NodeContent::Bytes(cipher)) = &child.content {
                                        let mut sig = signal_inner.lock().await;
                                        let dec_res = if enc_type == "skmsg" {
                                            sig.decrypt_group_message(&from, &sender, cipher)
                                        } else {
                                            let r = sig.decrypt_from_jid(&sender, &enc_type, cipher);
                                            if let Some(sess) = sig.sessions.get(&sender) {
                                                let _ = store_inner.save_session(&sender, sess);
                                            }
                                            r
                                        };

                                        if let Ok(plain) = dec_res {
                                            if let Ok(proto) = unwrap_and_unpad_proto(&plain) {
                                                if let Some(sk_dist) =
                                                    &proto.sender_key_distribution_message
                                                {
                                                    let _ = sig.process_sender_key_distribution(
                                                        &sk_dist.group_id,
                                                        &sender,
                                                        &sk_dist
                                                            .axolotl_sender_key_distribution_message,
                                                    );
                                                }

                                                let text = if !proto.conversation.is_empty() {
                                                    proto.conversation.clone()
                                                } else if let Some(ext) =
                                                    &proto.extended_text_message
                                                {
                                                    ext.text.clone()
                                                } else {
                                                    String::new()
                                                };

                                                tsfn_inner.call(
                                                    Ok(serde_json::json!({
                                                        "event": "messages.upsert",
                                                        "from": from,
                                                        "participant": participant,
                                                        "id": msg_id,
                                                        "text": text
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
                    } else {
                        tsfn_inner.call(
                            Ok(serde_json::json!({
                                "event": node.tag,
                                "attrs": node.attrs
                            })
                            .to_string()),
                            ThreadsafeFunctionCallMode::NonBlocking,
                        );
                    }
                });
            },
        );

        let transport_status = self.supervisor.active_transport.clone();
        let iq_status = self.iq.clone();
        let signal_status = self.signal.clone();

        tokio::spawn(async move {
            while let Some(st) = status_rx.recv().await {
                if st == "open" && is_registered {
                    let guard = transport_status.lock().await;
                    if let Some(nt) = guard.as_ref() {
                        let sig = signal_status.lock().await;
                        let _ = upload_pre_keys(&iq_status, nt, &sig).await;
                    }
                }
                tsfn.call(
                    Ok(serde_json::json!({"event": "connection.update", "status": st}).to_string()),
                    ThreadsafeFunctionCallMode::NonBlocking,
                );
            }
        });

        Ok(())
    }

    async fn with_transport(&self) -> Result<Arc<NoiseTransport>> {
        let guard = self.supervisor.active_transport.lock().await;
        guard
            .as_ref()
            .cloned()
            .ok_or_else(|| Error::from_reason("Socket no conectado"))
    }

    async fn my_jid(&self) -> Result<String> {
        let guard = self.creds.lock().await;
        guard
            .me_jid
            .clone()
            .ok_or_else(|| Error::from_reason("Dispositivo no vinculado"))
    }

    #[napi]
    pub async fn request_pairing_code(&self, phone_number: String) -> Result<String> {
        let creds = self.creds.lock().await.clone();
        let (code, node) =
            generate_pairing_code_request(&phone_number, &creds).map_err(Error::from_reason)?;
        let nt = self.with_transport().await?;
        self.iq
            .query(&nt, node, 15)
            .await
            .map_err(Error::from_reason)?;
        Ok(code)
    }

    #[napi]
    pub async fn send_text(
        &self,
        jid: String,
        text: String,
        quoted_id: Option<String>,
        quoted_participant: Option<String>,
        mentions: Option<Vec<String>>,
        is_forwarded: Option<bool>,
        expiration: Option<u32>,
    ) -> Result<String> {
        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let mut sig = self.signal.lock().await;

        let ctx = build_context_info(
            quoted_id,
            quoted_participant,
            mentions,
            is_forwarded.unwrap_or(false),
            expiration,
        );

        let proto = if ctx.is_some() {
            wa_proto::Message {
                extended_text_message: Some(wa_proto::ExtendedTextMessage {
                    text,
                    context_info: ctx,
                    ..Default::default()
                }),
                ..Default::default()
            }
        } else {
            wa_proto::Message {
                conversation: text,
                ..Default::default()
            }
        };

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &me,
            &jid,
            &proto,
            None,
            vec![],
        )
        .await
        .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn send_media(
        &self,
        jid: String,
        data: Buffer,
        media_kind: String,
        mimetype: String,
        caption: Option<String>,
        file_name: Option<String>,
        ptt: Option<bool>,
        view_once: Option<bool>,
    ) -> Result<String> {
        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let raw = data.as_ref();

        let (mtype, attr) = match media_kind.as_str() {
            "video" => (MediaType::Video, "video"),
            "audio" => (MediaType::Audio, if ptt.unwrap_or(false) { "ptt" } else { "audio" }),
            "document" => (MediaType::Document, "document"),
            "sticker" => (MediaType::Sticker, "sticker"),
            _ => (MediaType::Image, "image"),
        };

        let (url, direct_path, media_key, file_sha256, file_enc_sha256, file_length) = self
            .cdn
            .upload(&self.iq, &nt, raw, mtype)
            .await
            .map_err(Error::from_reason)?;

        let ts = now_unix();
        let vo = view_once.unwrap_or(false);

        let base_proto = match media_kind.as_str() {
            "video" => wa_proto::Message {
                video_message: Some(wa_proto::VideoMessage {
                    url,
                    direct_path,
                    mimetype,
                    caption: caption.unwrap_or_default(),
                    file_sha256: file_sha256.to_vec(),
                    file_enc_sha256: file_enc_sha256.to_vec(),
                    media_key: media_key.to_vec(),
                    file_length,
                    media_key_timestamp: ts,
                    view_once: vo,
                    ..Default::default()
                }),
                ..Default::default()
            },
            "audio" => wa_proto::Message {
                audio_message: Some(wa_proto::AudioMessage {
                    url,
                    direct_path,
                    mimetype,
                    ptt: ptt.unwrap_or(false),
                    file_sha256: file_sha256.to_vec(),
                    file_enc_sha256: file_enc_sha256.to_vec(),
                    media_key: media_key.to_vec(),
                    file_length,
                    media_key_timestamp: ts,
                    ..Default::default()
                }),
                ..Default::default()
            },
            "document" => wa_proto::Message {
                document_message: Some(wa_proto::DocumentMessage {
                    url,
                    direct_path,
                    mimetype,
                    file_name: file_name.unwrap_or_else(|| "archivo".into()),
                    file_sha256: file_sha256.to_vec(),
                    file_enc_sha256: file_enc_sha256.to_vec(),
                    media_key: media_key.to_vec(),
                    file_length,
                    media_key_timestamp: ts,
                    ..Default::default()
                }),
                ..Default::default()
            },
            "sticker" => wa_proto::Message {
                sticker_message: Some(wa_proto::StickerMessage {
                    url,
                    direct_path,
                    mimetype,
                    file_sha256: file_sha256.to_vec(),
                    file_enc_sha256: file_enc_sha256.to_vec(),
                    media_key: media_key.to_vec(),
                    file_length,
                    media_key_timestamp: ts,
                    ..Default::default()
                }),
                ..Default::default()
            },
            _ => wa_proto::Message {
                image_message: Some(wa_proto::ImageMessage {
                    url,
                    direct_path,
                    mimetype,
                    caption: caption.unwrap_or_default(),
                    file_sha256: file_sha256.to_vec(),
                    file_enc_sha256: file_enc_sha256.to_vec(),
                    media_key: media_key.to_vec(),
                    file_length,
                    media_key_timestamp: ts,
                    view_once: vo,
                    ..Default::default()
                }),
                ..Default::default()
            },
        };

        let final_proto = wrap_view_once(base_proto, vo);
        let mut sig = self.signal.lock().await;

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &me,
            &jid,
            &final_proto,
            Some(attr),
            vec![],
        )
        .await
        .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn download_media(
        &self,
        url: String,
        media_key_b64: String,
        media_kind: String,
    ) -> Result<Buffer> {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let key_vec = BASE64
            .decode(media_key_b64)
            .map_err(|e| Error::from_reason(e.to_string()))?;
        if key_vec.len() != 32 {
            return Err(Error::from_reason("mediaKey inválido"));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_vec);

        let mtype = match media_kind.as_str() {
            "video" => MediaType::Video,
            "audio" => MediaType::Audio,
            "document" => MediaType::Document,
            "sticker" => MediaType::Sticker,
            _ => MediaType::Image,
        };

        let bytes = self
            .cdn
            .download(&url, &key, mtype)
            .await
            .map_err(Error::from_reason)?;
        Ok(Buffer::from(bytes))
    }

    #[napi]
    pub async fn send_location(
        &self,
        jid: String,
        latitude: f64,
        longitude: f64,
        name: Option<String>,
        address: Option<String>,
    ) -> Result<String> {
        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let mut sig = self.signal.lock().await;

        let proto = wa_proto::Message {
            location_message: Some(wa_proto::LocationMessage {
                degrees_latitude: latitude,
                degrees_longitude: longitude,
                name: name.unwrap_or_default(),
                address: address.unwrap_or_default(),
                ..Default::default()
            }),
            ..Default::default()
        };

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &me,
            &jid,
            &proto,
            None,
            vec![],
        )
        .await
        .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn send_contact(
        &self,
        jid: String,
        display_name: String,
        vcard: String,
    ) -> Result<String> {
        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let mut sig = self.signal.lock().await;

        let proto = wa_proto::Message {
            contact_message: Some(wa_proto::ContactMessage {
                display_name,
                vcard,
                ..Default::default()
            }),
            ..Default::default()
        };

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &me,
            &jid,
            &proto,
            None,
            vec![],
        )
        .await
        .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn send_poll(
        &self,
        jid: String,
        name: String,
        options: Vec<String>,
        selectable_count: u32,
    ) -> Result<String> {
        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let mut sig = self.signal.lock().await;

        let opts = options
            .into_iter()
            .map(|option_name| wa_proto::poll_creation_message::Option { option_name })
            .collect();

        let proto = wa_proto::Message {
            poll_creation_message: Some(wa_proto::PollCreationMessage {
                name,
                options: opts,
                selectable_options_count: selectable_count,
                ..Default::default()
            }),
            ..Default::default()
        };

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &me,
            &jid,
            &proto,
            None,
            vec![],
        )
        .await
        .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn send_reaction(
        &self,
        jid: String,
        msg_id: String,
        from_me: bool,
        emoji: String,
        participant: Option<String>,
    ) -> Result<String> {
        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let mut sig = self.signal.lock().await;

        let proto = wa_proto::Message {
            reaction_message: Some(wa_proto::ReactionMessage {
                key: Some(wa_proto::MessageKey {
                    remote_jid: jid.clone(),
                    from_me,
                    id: msg_id,
                    participant: participant.unwrap_or_default(),
                }),
                text: emoji,
                sender_timestamp_ms: now_unix() * 1000,
            }),
            ..Default::default()
        };

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &me,
            &jid,
            &proto,
            None,
            vec![],
        )
        .await
        .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn edit_message(
        &self,
        jid: String,
        msg_id: String,
        new_text: String,
    ) -> Result<String> {
        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let mut sig = self.signal.lock().await;

        let proto = wa_proto::Message {
            protocol_message: Some(wa_proto::ProtocolMessage {
                key: Some(wa_proto::MessageKey {
                    remote_jid: jid.clone(),
                    from_me: true,
                    id: msg_id,
                    participant: String::new(),
                }),
                r#type: 14,
                edited_message: Some(Box::new(wa_proto::Message {
                    conversation: new_text,
                    ..Default::default()
                })),
                timestamp_ms: now_unix() * 1000,
                ..Default::default()
            }),
            ..Default::default()
        };

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &me,
            &jid,
            &proto,
            None,
            vec![],
        )
        .await
        .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn delete_message(
        &self,
        jid: String,
        msg_id: String,
        from_me: bool,
        participant: Option<String>,
    ) -> Result<String> {
        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let mut sig = self.signal.lock().await;

        let proto = wa_proto::Message {
            protocol_message: Some(wa_proto::ProtocolMessage {
                key: Some(wa_proto::MessageKey {
                    remote_jid: jid.clone(),
                    from_me,
                    id: msg_id,
                    participant: participant.unwrap_or_default(),
                }),
                r#type: 0,
                ..Default::default()
            }),
            ..Default::default()
        };

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &me,
            &jid,
            &proto,
            None,
            vec![],
        )
        .await
        .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn mark_read(
        &self,
        jid: String,
        msg_id: String,
        participant: Option<String>,
    ) -> Result<bool> {
        let nt = self.with_transport().await?;
        send_receipt_ack(&nt, &jid, &msg_id, participant.as_deref(), Some("read"))
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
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

        let (proto_msg, extra_nodes) =
            build_native_buttons_message(&title, &body, &footer, buttons);

        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let mut sig = self.signal.lock().await;

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &me,
            &jid,
            &proto_msg,
            None,
            extra_nodes,
        )
        .await
        .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn report_user(
        &self,
        target_jid: String,
        message_id: Option<String>,
        spam_flow: Option<String>,
    ) -> Result<bool> {
        let nt = self.with_transport().await?;
        let flow = spam_flow.unwrap_or_else(|| "MessageMenu".to_string());
        report_user_or_message(&self.iq, &nt, &target_jid, message_id.as_deref(), None, &flow)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }

    #[napi]
    pub async fn block_user(&self, target_jid: String, block: bool) -> Result<bool> {
        let nt = self.with_transport().await?;
        update_block_status(&self.iq, &nt, &target_jid, block)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }

    #[napi]
    pub async fn on_whatsapp(&self, phone_number: String) -> Result<String> {
        let nt = self.with_transport().await?;
        let res = check_number_exists(&self.iq, &nt, &phone_number)
            .await
            .map_err(Error::from_reason)?;
        Ok(serde_json::json!({"tag": res.tag, "attrs": res.attrs}).to_string())
    }

    #[napi]
    pub async fn newsletter_follow(&self, newsletter_jid: String) -> Result<bool> {
        let nt = self.with_transport().await?;
        newsletter_follow(&self.iq, &nt, &newsletter_jid)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }

    #[napi]
    pub async fn newsletter_unfollow(&self, newsletter_jid: String) -> Result<bool> {
        let nt = self.with_transport().await?;
        newsletter_unfollow(&self.iq, &nt, &newsletter_jid)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }

    #[napi]
    pub async fn newsletter_send_text(&self, newsletter_jid: String, text: String) -> Result<String> {
        let nt = self.with_transport().await?;
        newsletter_send_text(&nt, &newsletter_jid, &text)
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
        let nt = self.with_transport().await?;
        newsletter_react(&nt, &newsletter_jid, &server_msg_id, &emoji)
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
        let nt = self.with_transport().await?;
        let res = newsletter_fetch_messages(&self.iq, &nt, &newsletter_jid, count)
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
        let nt = self.with_transport().await?;
        let res = group_create(&self.iq, &nt, &subject, participants)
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
        let nt = self.with_transport().await?;
        group_participants_update(&self.iq, &nt, &group_jid, participants, &action)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }

    #[napi]
    pub async fn group_invite_code(&self, group_jid: String) -> Result<String> {
        let nt = self.with_transport().await?;
        let res = group_invite_code(&self.iq, &nt, &group_jid)
            .await
            .map_err(Error::from_reason)?;
        Ok(serde_json::json!({"tag": res.tag, "attrs": res.attrs}).to_string())
    }

    #[napi]
    pub async fn send_presence_update(&self, jid: String, presence_type: String) -> Result<bool> {
        let nt = self.with_transport().await?;
        send_presence_update(&nt, &jid, &presence_type)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }

    #[napi]
    pub async fn logout(&self) -> Result<bool> {
        self.supervisor.stop().await;
        Ok(true)
    }
}

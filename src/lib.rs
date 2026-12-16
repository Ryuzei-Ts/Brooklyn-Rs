pub mod auth;
pub mod crypto;
pub mod features;
pub mod socket;
pub mod store;

use auth::linking::{handle_pair_device_sign, replenish_pre_keys_if_needed, upload_pre_keys};
use auth::pairing::{encode_qr_payload, generate_pairing_code_request};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bytes::BytesMut;
use crypto::media_crypto::MediaType;
use crypto::signal::SignalProtocolStore;
use features::app_state_sync::{process_history_sync_notification, sync_app_state_collection};
use features::groups::{
    group_accept_invite, group_create, group_fetch_all_participating, group_invite_code,
    group_leave, group_participants_update, group_setting_update, group_update_description,
    group_update_subject, send_presence_update, GroupCache,
};
use features::interactive::{build_native_buttons_message, ButtonItem};
use features::media_cdn::MediaCdnClient;
use features::media_meta::{extract_audio_meta, extract_image_meta};
use features::messages_full::{
    build_context_info, now_unix, send_encrypted_proto_message, send_receipt_ack,
    send_stanza_ack, unwrap_and_unpad_proto, wrap_view_once,
};
use features::moderation::{check_number_exists, report_user_or_message, update_block_status};
use features::multidevice::DeviceCache;
use features::newsletter::{
    newsletter_fetch_messages, newsletter_follow, newsletter_react, newsletter_send_text,
    newsletter_unfollow,
};
use features::polls_and_lists::{build_carousel_message, build_list_message, decrypt_poll_vote};
use features::profile::{fetch_blocklist, get_profile_picture, update_profile_status};
use features::profile_and_calls::{
    reject_incoming_call, remove_profile_picture, set_profile_picture,
};
use features::retry_cache::OutboundRetryCache;
use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ErrorStrategy, ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use rand::RngCore;
use socket::frame::{encode_node, BinaryNode, NodeContent};
use socket::iq::IqManager;
use socket::noise::{extract_qr_ref, wa_proto, ConnectionSupervisor, NoiseTransport};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use store::sqlite::{AuthCredentials, SessionStore, StoredPollInfo};
use tokio::sync::Mutex;

#[napi(object)]
#[derive(Clone, Debug)]
pub struct BrooklynConfig {
    pub session_name: String,
    pub push_name: Option<String>,
    pub proxy_url: Option<String>,
    pub auto_reject_calls: Option<bool>,
    pub browser: Option<Vec<String>>,
    pub version: Option<Vec<u32>>,
    pub sync_full_history: Option<bool>,
    pub mark_online_on_connect: Option<bool>,
    pub default_query_timeout_ms: Option<u32>,
    pub country_code: Option<String>,
    pub language: Option<String>,
}

#[napi]
pub struct BrooklynClient {
    config: BrooklynConfig,
    query_timeout_secs: u64,
    auto_reject_calls: Arc<AtomicBool>,
    supervisor: Arc<ConnectionSupervisor>,
    iq: Arc<IqManager>,
    store: Arc<SessionStore>,
    creds: Arc<Mutex<AuthCredentials>>,
    signal: Arc<Mutex<SignalProtocolStore>>,
    cdn: Arc<MediaCdnClient>,
    device_cache: Arc<DeviceCache>,
    group_cache: Arc<GroupCache>,
    retry_cache: Arc<OutboundRetryCache>,
}

fn serialize_parsed_message(
    store: &SessionStore,
    chat_jid: &str,
    participant: Option<&str>,
    msg_id: &str,
    from_me: bool,
    proto: &wa_proto::Message,
) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "event": "messages.upsert",
        "key": {
            "remoteJid": chat_jid,
            "fromMe": from_me,
            "id": msg_id,
            "participant": participant
        }
    });

    if !proto.conversation.is_empty() {
        payload["type"] = serde_json::json!("text");
        payload["text"] = serde_json::json!(proto.conversation);
    } else if let Some(ext) = &proto.extended_text_message {
        payload["type"] = serde_json::json!("text");
        payload["text"] = serde_json::json!(ext.text);
        if let Some(ctx) = &ext.context_info {
            payload["mentions"] = serde_json::json!(ctx.mentioned_jid);
            if !ctx.stanza_id.is_empty() {
                payload["quotedId"] = serde_json::json!(ctx.stanza_id);
            }
        }
    } else if let Some(img) = &proto.image_message {
        payload["type"] = serde_json::json!("image");
        payload["caption"] = serde_json::json!(img.caption);
        payload["mimetype"] = serde_json::json!(img.mimetype);
        payload["width"] = serde_json::json!(img.width);
        payload["height"] = serde_json::json!(img.height);
        payload["url"] = serde_json::json!(img.url);
        payload["mediaKey"] = serde_json::json!(BASE64.encode(&img.media_key));
    } else if let Some(vid) = &proto.video_message {
        payload["type"] = serde_json::json!("video");
        payload["caption"] = serde_json::json!(vid.caption);
        payload["mimetype"] = serde_json::json!(vid.mimetype);
        payload["seconds"] = serde_json::json!(vid.seconds);
        payload["url"] = serde_json::json!(vid.url);
        payload["mediaKey"] = serde_json::json!(BASE64.encode(&vid.media_key));
    } else if let Some(aud) = &proto.audio_message {
        payload["type"] = serde_json::json!("audio");
        payload["ptt"] = serde_json::json!(aud.ptt);
        payload["seconds"] = serde_json::json!(aud.seconds);
        payload["mimetype"] = serde_json::json!(aud.mimetype);
        payload["url"] = serde_json::json!(aud.url);
        payload["mediaKey"] = serde_json::json!(BASE64.encode(&aud.media_key));
    } else if let Some(doc) = &proto.document_message {
        payload["type"] = serde_json::json!("document");
        payload["fileName"] = serde_json::json!(doc.file_name);
        payload["mimetype"] = serde_json::json!(doc.mimetype);
        payload["url"] = serde_json::json!(doc.url);
        payload["mediaKey"] = serde_json::json!(BASE64.encode(&doc.media_key));
    } else if let Some(stk) = &proto.sticker_message {
        payload["type"] = serde_json::json!("sticker");
        payload["mimetype"] = serde_json::json!(stk.mimetype);
        payload["url"] = serde_json::json!(stk.url);
        payload["mediaKey"] = serde_json::json!(BASE64.encode(&stk.media_key));
    } else if let Some(loc) = &proto.location_message {
        payload["type"] = serde_json::json!("location");
        payload["latitude"] = serde_json::json!(loc.degrees_latitude);
        payload["longitude"] = serde_json::json!(loc.degrees_longitude);
        payload["name"] = serde_json::json!(loc.name);
        payload["address"] = serde_json::json!(loc.address);
    } else if let Some(cnt) = &proto.contact_message {
        payload["type"] = serde_json::json!("contact");
        payload["displayName"] = serde_json::json!(cnt.display_name);
        payload["vcard"] = serde_json::json!(cnt.vcard);
    } else if let Some(poll) = &proto.poll_creation_message {
        payload["type"] = serde_json::json!("poll");
        payload["name"] = serde_json::json!(poll.name);
        let opts: Vec<String> = poll.options.iter().map(|o| o.option_name.clone()).collect();
        payload["options"] = serde_json::json!(opts.clone());
        if let Some(mctx) = &proto.message_context_info {
            if !mctx.message_secret.is_empty() {
                let creator = participant.unwrap_or(chat_jid).to_string();
                let _ = store.save_poll_info(
                    msg_id,
                    &StoredPollInfo {
                        creator_jid: creator,
                        secret: mctx.message_secret.clone(),
                        options: opts,
                    },
                );
            }
        }
    } else if let Some(poll_upd) = &proto.poll_update_message {
        payload["event"] = serde_json::json!("messages.poll-vote");
        if let (Some(p_key), Some(vote)) = (&poll_upd.poll_creation_message_key, &poll_upd.vote) {
            payload["pollId"] = serde_json::json!(p_key.id);
            let voter = participant.unwrap_or(chat_jid);
            if let Some(info) = store.get_poll_info(&p_key.id) {
                if let Ok(selected) = decrypt_poll_vote(
                    &info,
                    &p_key.id,
                    voter,
                    &vote.enc_payload,
                    &vote.enc_iv,
                ) {
                    payload["selectedOptions"] = serde_json::json!(selected);
                }
            }
        }
    } else if let Some(react) = &proto.reaction_message {
        payload["event"] = serde_json::json!("messages.reaction");
        payload["emoji"] = serde_json::json!(react.text);
        if let Some(k) = &react.key {
            payload["targetId"] = serde_json::json!(k.id);
        }
    } else if let Some(resp) = &proto.interactive_response_message {
        payload["type"] = serde_json::json!("button_reply");
        if let Some(nf) = &resp.native_flow_response_message {
            payload["buttonName"] = serde_json::json!(nf.name);
            payload["paramsJson"] = serde_json::json!(nf.params_json);
        }
    } else if let Some(prot) = &proto.protocol_message {
        if prot.r#type == 0 {
            payload["event"] = serde_json::json!("messages.delete");
            if let Some(k) = &prot.key {
                payload["deletedId"] = serde_json::json!(k.id);
            }
        } else if prot.r#type == 14 {
            payload["event"] = serde_json::json!("messages.update");
            if let Some(k) = &prot.key {
                payload["editedId"] = serde_json::json!(k.id);
            }
            if let Some(ed) = &prot.edited_message {
                payload["newText"] = serde_json::json!(ed.conversation);
            }
        }
    }

    payload
}

#[napi]
impl BrooklynClient {
    #[napi(constructor)]
    pub fn new(config: BrooklynConfig) -> Result<Self> {
        let db_path = format!("{}.db", config.session_name);
        let store = SessionStore::new(&db_path).map_err(Error::from_reason)?;
        let creds = store.load_or_create_creds().map_err(Error::from_reason)?;
        let signal = store
            .load_signal_store(&creds)
            .map_err(Error::from_reason)?;

        let timeout_secs = (config.default_query_timeout_ms.unwrap_or(15000) / 1000).max(1) as u64;
        let auto_reject = config.auto_reject_calls.unwrap_or(true);

        Ok(Self {
            config,
            query_timeout_secs: timeout_secs,
            auto_reject_calls: Arc::new(AtomicBool::new(auto_reject)),
            supervisor: Arc::new(ConnectionSupervisor::new()),
            iq: Arc::new(IqManager::new()),
            store: Arc::new(store),
            creds: Arc::new(Mutex::new(creds)),
            signal: Arc::new(Mutex::new(signal)),
            cdn: Arc::new(MediaCdnClient::new()),
            device_cache: Arc::new(DeviceCache::new()),
            group_cache: Arc::new(GroupCache::new()),
            retry_cache: Arc::new(OutboundRetryCache::new()),
        })
    }

    #[napi]
    pub fn connect(
        &self,
        #[napi(ts_arg_type = "(err: Error | null, event: string) => void")] callback: JsFunction,
    ) -> Result<()> {
        let tsfn: ThreadsafeFunction<String, ErrorStrategy::CalleeHandled> =
            callback.create_threadsafe_function(0, |ctx| Ok(vec![ctx.value]))?;

        let config = self.config.clone();
        let supervisor = self.supervisor.clone();
        let iq = self.iq.clone();
        let store = self.store.clone();
        let creds_arc = self.creds.clone();
        let signal_arc = self.signal.clone();
        let cdn_clone = self.cdn.clone();
        let device_cache_clone = self.device_cache.clone();
        let group_cache_clone = self.group_cache.clone();
        let retry_cache_clone = self.retry_cache.clone();
        let reject_calls_flag = self.auto_reject_calls.clone();

        tokio::spawn(async move {
            let creds_snapshot = creds_arc.lock().await.clone();
            let is_registered = creds_snapshot.me_jid.is_some();

            let username = creds_snapshot
                .me_jid
                .as_ref()
                .and_then(|j| j.split('@').next())
                .and_then(|u| u.split(':').next())
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(0);

            let browser = config.browser.clone().unwrap_or_else(|| {
                vec![
                    "Brooklyn-Rs".into(),
                    "Chrome".into(),
                    "128.0.0".into(),
                ]
            });
            let manufacturer = browser.first().cloned().unwrap_or_else(|| "Brooklyn-Rs".into());
            let device = browser.get(1).cloned().unwrap_or_else(|| "Chrome".into());
            let os_version = browser.get(2).cloned().unwrap_or_else(|| "128.0.0".into());

            let ver = config.version.clone().unwrap_or_else(|| vec![2, 3000, 1015901307]);
            let v_primary = ver.first().copied().unwrap_or(2);
            let v_secondary = ver.get(1).copied().unwrap_or(3000);
            let v_tertiary = ver.get(2).copied().unwrap_or(1015901307);

            let push_name = config
                .push_name
                .clone()
                .unwrap_or_else(|| config.session_name.clone());
            let lang = config.language.clone().unwrap_or_else(|| "es".into());
            let country = config.country_code.clone().unwrap_or_else(|| "MX".into());

            let payload = wa_proto::ClientPayload {
                username,
                passive: is_registered,
                push_name,
                connect_type: 1,
                connect_reason: 1,
                user_agent: Some(wa_proto::client_payload::UserAgent {
                    platform: 14,
                    app_version: Some(wa_proto::client_payload::user_agent::AppVersion {
                        primary: v_primary,
                        secondary: v_secondary,
                        tertiary: v_tertiary,
                    }),
                    os_version,
                    manufacturer,
                    device,
                    release_channel: "RELEASE".into(),
                    locale_language_iso6391: lang,
                    locale_country_iso31661_alpha2: country,
                    ..Default::default()
                }),
                web_info: Some(wa_proto::client_payload::WebInfo {
                    web_sub_platform: 0,
                    ..Default::default()
                }),
                ..Default::default()
            };

            let iq_clone = iq.clone();
            let store_clone = store.clone();
            let creds_inner_arc = creds_arc.clone();
            let signal_inner_arc = signal_arc.clone();
            let transport_slot = supervisor.active_transport.clone();
            let tsfn_node = tsfn.clone();

            let mut status_rx = supervisor.start_loop(
                creds_snapshot.clone(),
                payload,
                config.proxy_url.clone(),
                move |node| {
                    if iq_clone.resolve(node.clone()) {
                        return;
                    }

                    let transport_slot_inner = transport_slot.clone();
                    let store_inner = store_clone.clone();
                    let creds_inner = creds_inner_arc.clone();
                    let signal_inner = signal_inner_arc.clone();
                    let iq_inner = iq_clone.clone();
                    let cdn_inner = cdn_clone.clone();
                    let dev_cache_inner = device_cache_clone.clone();
                    let grp_cache_inner = group_cache_clone.clone();
                    let retry_inner = retry_cache_clone.clone();
                    let reject_flag = reject_calls_flag.clone();
                    let tsfn_inner = tsfn_node.clone();

                    if let Some(qr_ref) = extract_qr_ref(&node) {
                        let req_id = node.attrs.get("id").cloned().unwrap_or_default();
                        let req_from = node
                            .attrs
                            .get("from")
                            .cloned()
                            .unwrap_or_else(|| "s.whatsapp.net".into());
                        let qr_data = encode_qr_payload(&qr_ref, &creds_snapshot);

                        tokio::spawn(async move {
                            if !req_id.is_empty() {
                                let guard = transport_slot_inner.lock().await;
                                if let Some(nt) = guard.as_ref() {
                                    let mut ack_attrs = HashMap::new();
                                    ack_attrs.insert("to".into(), req_from);
                                    ack_attrs.insert("id".into(), req_id);
                                    ack_attrs.insert("type".into(), "result".into());
                                    let ack_node = BinaryNode {
                                        tag: "iq".into(),
                                        attrs: ack_attrs,
                                        content: None,
                                    };
                                    let mut buf = BytesMut::with_capacity(64);
                                    encode_node(&ack_node, &mut buf);
                                    let _ = nt.send_encrypted(&buf).await;
                                }
                            }

                            tsfn_inner.call(
                                Ok(serde_json::json!({"event": "connection.update", "qr": qr_data})
                                    .to_string()),
                                ThreadsafeFunctionCallMode::NonBlocking,
                            );
                        });
                        return;
                    }

                    tokio::spawn(async move {
                        if node.tag == "call" {
                            let guard = transport_slot_inner.lock().await;
                            if let Some(nt) = guard.as_ref() {
                                let _ = send_stanza_ack(nt, &node).await;
                                if reject_flag.load(Ordering::SeqCst) {
                                    if let Ok(Some((from, call_id, is_video))) =
                                        reject_incoming_call(nt, &node).await
                                    {
                                        tsfn_inner.call(
                                            Ok(serde_json::json!({
                                                "event": "call",
                                                "from": from,
                                                "id": call_id,
                                                "isVideo": is_video,
                                                "status": "reject"
                                            })
                                            .to_string()),
                                            ThreadsafeFunctionCallMode::NonBlocking,
                                        );
                                    }
                                }
                            }
                            return;
                        }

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

                        if node.tag == "notification" {
                            {
                                let guard = transport_slot_inner.lock().await;
                                if let Some(nt) = guard.as_ref() {
                                    let _ = send_stanza_ack(nt, &node).await;
                                }
                            }

                            let n_type = node.attrs.get("type").cloned().unwrap_or_default();
                            let from = node.attrs.get("from").cloned().unwrap_or_default();

                            if n_type == "encrypt" {
                                let guard = transport_slot_inner.lock().await;
                                if let Some(nt) = guard.as_ref() {
                                    let mut sig = signal_inner.lock().await;
                                    let _ = replenish_pre_keys_if_needed(
                                        &iq_inner,
                                        nt,
                                        &mut sig,
                                        &store_inner,
                                        true,
                                    )
                                    .await;
                                }
                            } else if n_type == "devices" {
                                dev_cache_inner.invalidate(&from);
                            } else if n_type == "w:gp2" {
                                grp_cache_inner.invalidate(&from);
                                tsfn_inner.call(
                                    Ok(serde_json::json!({
                                        "event": "groups.update",
                                        "id": from,
                                        "attrs": node.attrs
                                    })
                                    .to_string()),
                                    ThreadsafeFunctionCallMode::NonBlocking,
                                );
                            } else if n_type == "server_sync" {
                                let guard = transport_slot_inner.lock().await;
                                if let Some(nt) = guard.as_ref() {
                                    if let Some(NodeContent::Children(children)) = &node.content {
                                        for c in children {
                                            if c.tag == "collection" {
                                                if let Some(name) = c.attrs.get("name") {
                                                    if let Ok(sync_res) = sync_app_state_collection(
                                                        &iq_inner,
                                                        nt,
                                                        &store_inner,
                                                        name,
                                                    )
                                                    .await
                                                    {
                                                        if !sync_res.contacts.is_empty() {
                                                            tsfn_inner.call(
                                                                Ok(serde_json::json!({
                                                                    "event": "contacts.upsert",
                                                                    "contacts": sync_res.contacts
                                                                })
                                                                .to_string()),
                                                                ThreadsafeFunctionCallMode::NonBlocking,
                                                            );
                                                        }
                                                        if !sync_res.chats.is_empty() {
                                                            tsfn_inner.call(
                                                                Ok(serde_json::json!({
                                                                    "event": "chats.update",
                                                                    "chats": sync_res.chats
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
                                }
                            }
                            return;
                        }

                        if node.tag == "receipt" {
                            let guard = transport_slot_inner.lock().await;
                            if let Some(nt) = guard.as_ref() {
                                let _ = send_stanza_ack(nt, &node).await;
                                let mut sig = signal_inner.lock().await;
                                if let Ok(Some((from, msg_id, count))) = retry_inner
                                    .handle_retry_and_resend(
                                        &iq_inner,
                                        nt,
                                        &mut sig,
                                        &store_inner,
                                        &node,
                                    )
                                    .await
                                {
                                    tsfn_inner.call(
                                        Ok(serde_json::json!({
                                            "event": "messages.retry",
                                            "from": from,
                                            "id": msg_id,
                                            "count": count
                                        })
                                        .to_string()),
                                        ThreadsafeFunctionCallMode::NonBlocking,
                                    );
                                    return;
                                }
                            }
                            tsfn_inner.call(
                                Ok(serde_json::json!({
                                    "event": "message-receipt.update",
                                    "attrs": node.attrs
                                })
                                .to_string()),
                                ThreadsafeFunctionCallMode::NonBlocking,
                            );
                            return;
                        }

                        if node.tag == "presence" || node.tag == "chatstate" {
                            tsfn_inner.call(
                                Ok(serde_json::json!({
                                    "event": "presence.update",
                                    "attrs": node.attrs
                                })
                                .to_string()),
                                ThreadsafeFunctionCallMode::NonBlocking,
                            );
                            return;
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

                            let me_jid = creds_inner
                                .lock()
                                .await
                                .me_jid
                                .clone()
                                .unwrap_or_default();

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
                                                match sig.decrypt_from_jid(&sender, &enc_type, cipher) {
                                                    Ok((plain, consumed_opk)) => {
                                                        if let Some(opk_id) = consumed_opk {
                                                            let _ = store_inner.delete_pre_key(opk_id);
                                                        }
                                                        if let Some(sess) = sig.sessions.get(&sender) {
                                                            let _ =
                                                                store_inner.save_session(&sender, sess);
                                                        }
                                                        Ok(plain)
                                                    }
                                                    Err(e) => Err(e),
                                                }
                                            };

                                            if let Ok(plain) = dec_res {
                                                if let Ok((proto, dsm_dest)) =
                                                    unwrap_and_unpad_proto(&plain)
                                                {
                                                    if let Some(sk_dist) =
                                                        &proto.sender_key_distribution_message
                                                    {
                                                        let _ = sig.process_sender_key_distribution(
                                                            &sk_dist.group_id,
                                                            &sender,
                                                            &sk_dist
                                                                .axolotl_sender_key_distribution_message,
                                                        );
                                                        let sk_key =
                                                            format!("{}::{}", sk_dist.group_id, sender);
                                                        if let Some(rec) = sig.sender_keys.get(&sk_key)
                                                        {
                                                            let _ = store_inner
                                                                .save_sender_key(&sk_key, rec);
                                                        }
                                                    }

                                                    if let Some(prot) = &proto.protocol_message {
                                                        if let Some(share) =
                                                            &prot.app_state_sync_key_share
                                                        {
                                                            for k in &share.keys {
                                                                if let (Some(kid), Some(kdata)) =
                                                                    (&k.key_id, &k.key_data)
                                                                {
                                                                    let _ = store_inner
                                                                        .save_app_state_key(
                                                                            &kid.key_id,
                                                                            &kdata.key_data,
                                                                        );
                                                                }
                                                            }
                                                        }
                                                        if let Some(hs_notif) =
                                                            &prot.history_sync_notification
                                                        {
                                                            if let Ok(hs_json) =
                                                                process_history_sync_notification(
                                                                    &cdn_inner,
                                                                    hs_notif,
                                                                )
                                                                .await
                                                            {
                                                                tsfn_inner.call(
                                                                    Ok(hs_json.to_string()),
                                                                    ThreadsafeFunctionCallMode::NonBlocking,
                                                                );
                                                            }
                                                            continue;
                                                        }
                                                    }

                                                    let from_me = dsm_dest.is_some()
                                                        || DeviceCache::same_user(&sender, &me_jid);
                                                    let chat_jid =
                                                        dsm_dest.unwrap_or_else(|| from.clone());

                                                    let json_ev = serialize_parsed_message(
                                                        &store_inner,
                                                        &chat_jid,
                                                        participant.as_deref(),
                                                        &msg_id,
                                                        from_me,
                                                        &proto,
                                                    );
                                                    tsfn_inner.call(
                                                        Ok(json_ev.to_string()),
                                                        ThreadsafeFunctionCallMode::NonBlocking,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    });
                },
            );

            let transport_status = supervisor.active_transport.clone();
            let iq_status = iq.clone();
            let signal_status = signal_arc.clone();
            let store_status = store.clone();
            let mark_online = config.mark_online_on_connect.unwrap_or(true);

            while let Some(st) = status_rx.recv().await {
                if st == "open" {
                    let guard = transport_status.lock().await;
                    if let Some(nt) = guard.as_ref() {
                        if mark_online {
                            let mut attrs = HashMap::new();
                            attrs.insert("type".into(), "available".into());
                            let pres_node = BinaryNode {
                                tag: "presence".into(),
                                attrs,
                                content: None,
                            };
                            let mut buf = BytesMut::with_capacity(64);
                            encode_node(&pres_node, &mut buf);
                            let _ = nt.send_encrypted(&buf).await;
                        }
                        if is_registered {
                            let mut sig = signal_status.lock().await;
                            let _ = replenish_pre_keys_if_needed(
                                &iq_status,
                                nt,
                                &mut sig,
                                &store_status,
                                false,
                            )
                            .await;
                        }
                    }
                }
                tsfn.call(
                    Ok(serde_json::json!({"event": "connection.update", "connection": st})
                        .to_string()),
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
    pub fn set_auto_reject_calls(&self, enabled: bool) {
        self.auto_reject_calls.store(enabled, Ordering::SeqCst);
    }

    #[napi]
    pub async fn sync_app_state(&self, collection: String) -> Result<String> {
        let nt = self.with_transport().await?;
        let res = sync_app_state_collection(&self.iq, &nt, &self.store, &collection)
            .await
            .map_err(Error::from_reason)?;
        serde_json::to_string(&res).map_err(|e| Error::from_reason(e.to_string()))
    }

    #[napi]
    pub async fn request_pairing_code(&self, phone_number: String) -> Result<String> {
        let creds = self.creds.lock().await.clone();
        let (code, node) =
            generate_pairing_code_request(&phone_number, &creds).map_err(Error::from_reason)?;
        let nt = self.with_transport().await?;
        self.iq
            .query(&nt, node, self.query_timeout_secs)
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
        status_jid_list: Option<Vec<String>>,
        quoted_text: Option<String>,
    ) -> Result<String> {
        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let mut sig = self.signal.lock().await;

        let ctx = build_context_info(
            quoted_id,
            quoted_participant,
            quoted_text,
            mentions,
            is_forwarded.unwrap_or(false),
            expiration,
        );

        let proto = if ctx.is_some() {
            wa_proto::Message {
                extended_text_message: Some(Box::new(wa_proto::ExtendedTextMessage {
                    text,
                    context_info: ctx.map(Box::new),
                    ..Default::default()
                })),
                ..Default::default()
            }
        } else {
            wa_proto::Message {
                conversation: text,
                ..Default::default()
            }
        };

        let msg_id = send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &self.device_cache,
            &self.group_cache,
            &me,
            &jid,
            &proto,
            None,
            vec![],
            status_jid_list,
        )
        .await
        .map_err(Error::from_reason)?;

        self.retry_cache.put(msg_id.clone(), jid, &proto, None);
        Ok(msg_id)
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
        status_jid_list: Option<Vec<String>>,
    ) -> Result<String> {
        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let raw = data.as_ref();

        let (mtype, attr) = match media_kind.as_str() {
            "video" => (MediaType::Video, "video"),
            "audio" => (
                MediaType::Audio,
                if ptt.unwrap_or(false) { "ptt" } else { "audio" },
            ),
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
                video_message: Some(Box::new(wa_proto::VideoMessage {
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
                })),
                ..Default::default()
            },
            "audio" => {
                let ameta = extract_audio_meta(raw);
                wa_proto::Message {
                    audio_message: Some(Box::new(wa_proto::AudioMessage {
                        url,
                        direct_path,
                        mimetype,
                        ptt: ptt.unwrap_or(false),
                        seconds: ameta.seconds,
                        waveform: ameta.waveform,
                        file_sha256: file_sha256.to_vec(),
                        file_enc_sha256: file_enc_sha256.to_vec(),
                        media_key: media_key.to_vec(),
                        file_length,
                        media_key_timestamp: ts,
                        ..Default::default()
                    })),
                    ..Default::default()
                }
            }
            "document" => wa_proto::Message {
                document_message: Some(Box::new(wa_proto::DocumentMessage {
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
                })),
                ..Default::default()
            },
            "sticker" => {
                let imeta = extract_image_meta(raw);
                wa_proto::Message {
                    sticker_message: Some(Box::new(wa_proto::StickerMessage {
                        url,
                        direct_path,
                        mimetype,
                        width: imeta.width,
                        height: imeta.height,
                        file_sha256: file_sha256.to_vec(),
                        file_enc_sha256: file_enc_sha256.to_vec(),
                        media_key: media_key.to_vec(),
                        file_length,
                        media_key_timestamp: ts,
                        ..Default::default()
                    })),
                    ..Default::default()
                }
            }
            _ => {
                let imeta = extract_image_meta(raw);
                wa_proto::Message {
                    image_message: Some(Box::new(wa_proto::ImageMessage {
                        url,
                        direct_path,
                        mimetype,
                        caption: caption.unwrap_or_default(),
                        width: imeta.width,
                        height: imeta.height,
                        jpeg_thumbnail: imeta.jpeg_thumbnail,
                        file_sha256: file_sha256.to_vec(),
                        file_enc_sha256: file_enc_sha256.to_vec(),
                        media_key: media_key.to_vec(),
                        file_length,
                        media_key_timestamp: ts,
                        view_once: vo,
                        ..Default::default()
                    })),
                    ..Default::default()
                }
            }
        };

        let final_proto = wrap_view_once(base_proto, vo);
        let mut sig = self.signal.lock().await;

        let msg_id = send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &self.device_cache,
            &self.group_cache,
            &me,
            &jid,
            &final_proto,
            Some(attr),
            vec![],
            status_jid_list,
        )
        .await
        .map_err(Error::from_reason)?;

        self.retry_cache
            .put(msg_id.clone(), jid, &final_proto, Some(attr));
        Ok(msg_id)
    }

    #[napi]
    pub async fn download_media(
        &self,
        url: String,
        media_key_b64: String,
        media_kind: String,
    ) -> Result<Buffer> {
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
            location_message: Some(Box::new(wa_proto::LocationMessage {
                degrees_latitude: latitude,
                degrees_longitude: longitude,
                name: name.unwrap_or_default(),
                address: address.unwrap_or_default(),
                ..Default::default()
            })),
            ..Default::default()
        };

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &self.device_cache,
            &self.group_cache,
            &me,
            &jid,
            &proto,
            None,
            vec![],
            None,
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
            contact_message: Some(Box::new(wa_proto::ContactMessage {
                display_name,
                vcard,
                ..Default::default()
            })),
            ..Default::default()
        };

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &self.device_cache,
            &self.group_cache,
            &me,
            &jid,
            &proto,
            None,
            vec![],
            None,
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

        let mut secret = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);

        let opts = options
            .iter()
            .map(|option_name| wa_proto::poll_creation_message::Option {
                option_name: option_name.clone(),
            })
            .collect();

        let proto = wa_proto::Message {
            poll_creation_message: Some(Box::new(wa_proto::PollCreationMessage {
                name,
                options: opts,
                selectable_options_count: selectable_count,
                ..Default::default()
            })),
            message_context_info: Some(wa_proto::MessageContextInfo {
                message_secret: secret.clone(),
            }),
            ..Default::default()
        };

        let msg_id = send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &self.device_cache,
            &self.group_cache,
            &me,
            &jid,
            &proto,
            None,
            vec![],
            None,
        )
        .await
        .map_err(Error::from_reason)?;

        let _ = self.store.save_poll_info(
            &msg_id,
            &StoredPollInfo {
                creator_jid: me,
                secret,
                options,
            },
        );

        Ok(msg_id)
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
            &self.device_cache,
            &self.group_cache,
            &me,
            &jid,
            &proto,
            None,
            vec![],
            None,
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
            protocol_message: Some(Box::new(wa_proto::ProtocolMessage {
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
            })),
            ..Default::default()
        };

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &self.device_cache,
            &self.group_cache,
            &me,
            &jid,
            &proto,
            None,
            vec![],
            None,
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
            protocol_message: Some(Box::new(wa_proto::ProtocolMessage {
                key: Some(wa_proto::MessageKey {
                    remote_jid: jid.clone(),
                    from_me,
                    id: msg_id,
                    participant: participant.unwrap_or_default(),
                }),
                r#type: 0,
                ..Default::default()
            })),
            ..Default::default()
        };

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &self.device_cache,
            &self.group_cache,
            &me,
            &jid,
            &proto,
            None,
            vec![],
            None,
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
            &self.device_cache,
            &self.group_cache,
            &me,
            &jid,
            &proto_msg,
            None,
            extra_nodes,
            None,
        )
        .await
        .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn send_list(
        &self,
        jid: String,
        title: String,
        body: String,
        footer: String,
        button_text: String,
        sections_json: String,
    ) -> Result<String> {
        let (proto_msg, extra_nodes) =
            build_list_message(&title, &body, &footer, &button_text, &sections_json)
                .map_err(Error::from_reason)?;

        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let mut sig = self.signal.lock().await;

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &self.device_cache,
            &self.group_cache,
            &me,
            &jid,
            &proto_msg,
            None,
            extra_nodes,
            None,
        )
        .await
        .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn send_carousel(
        &self,
        jid: String,
        body: String,
        footer: String,
        cards_json: String,
    ) -> Result<String> {
        let (proto_msg, extra_nodes) =
            build_carousel_message(&body, &footer, &cards_json).map_err(Error::from_reason)?;

        let nt = self.with_transport().await?;
        let me = self.my_jid().await?;
        let mut sig = self.signal.lock().await;

        send_encrypted_proto_message(
            &self.iq,
            &nt,
            &mut sig,
            &self.store,
            &self.device_cache,
            &self.group_cache,
            &me,
            &jid,
            &proto_msg,
            None,
            extra_nodes,
            None,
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
    pub async fn fetch_blocklist(&self) -> Result<Vec<String>> {
        let nt = self.with_transport().await?;
        fetch_blocklist(&self.iq, &nt)
            .await
            .map_err(Error::from_reason)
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
    pub async fn get_profile_picture(&self, jid: String, high_res: Option<bool>) -> Result<String> {
        let nt = self.with_transport().await?;
        get_profile_picture(&self.iq, &nt, &jid, high_res.unwrap_or(true))
            .await
            .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn update_profile_picture(
        &self,
        image_data: Buffer,
        target_jid: Option<String>,
    ) -> Result<String> {
        let nt = self.with_transport().await?;
        set_profile_picture(&self.iq, &nt, target_jid.as_deref(), image_data.to_vec())
            .await
            .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn remove_profile_picture(&self, target_jid: Option<String>) -> Result<bool> {
        let nt = self.with_transport().await?;
        remove_profile_picture(&self.iq, &nt, target_jid.as_deref())
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
    }

    #[napi]
    pub async fn update_profile_status(&self, status_text: String) -> Result<bool> {
        let nt = self.with_transport().await?;
        update_profile_status(&self.iq, &nt, &status_text)
            .await
            .map_err(Error::from_reason)?;
        Ok(true)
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
    pub async fn group_metadata(&self, group_jid: String) -> Result<String> {
        let nt = self.with_transport().await?;
        let meta = self
            .group_cache
            .get_metadata(&self.iq, &nt, &group_jid, true)
            .await
            .map_err(Error::from_reason)?;
        serde_json::to_string(&meta).map_err(|e| Error::from_reason(e.to_string()))
    }

    #[napi]
    pub async fn group_fetch_all_participating(&self) -> Result<String> {
        let nt = self.with_transport().await?;
        let list = group_fetch_all_participating(&self.iq, &nt)
            .await
            .map_err(Error::from_reason)?;
        serde_json::to_string(&list).map_err(|e| Error::from_reason(e.to_string()))
    }

    #[napi]
    pub async fn group_create(
        &self,
        subject: String,
        participants: Vec<String>,
    ) -> Result<String> {
        let nt = self.with_transport().await?;
        let meta = group_create(&self.iq, &nt, &subject, participants)
            .await
            .map_err(Error::from_reason)?;
        serde_json::to_string(&meta).map_err(|e| Error::from_reason(e.to_string()))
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
        self.group_cache.invalidate(&group_jid);
        Ok(true)
    }

    #[napi]
    pub async fn group_update_subject(&self, group_jid: String, subject: String) -> Result<bool> {
        let nt = self.with_transport().await?;
        group_update_subject(&self.iq, &nt, &group_jid, &subject)
            .await
            .map_err(Error::from_reason)?;
        self.group_cache.invalidate(&group_jid);
        Ok(true)
    }

    #[napi]
    pub async fn group_update_description(
        &self,
        group_jid: String,
        description: String,
    ) -> Result<bool> {
        let nt = self.with_transport().await?;
        group_update_description(&self.iq, &nt, &group_jid, &description)
            .await
            .map_err(Error::from_reason)?;
        self.group_cache.invalidate(&group_jid);
        Ok(true)
    }

    #[napi]
    pub async fn group_setting_update(&self, group_jid: String, setting: String) -> Result<bool> {
        let nt = self.with_transport().await?;
        group_setting_update(&self.iq, &nt, &group_jid, &setting)
            .await
            .map_err(Error::from_reason)?;
        self.group_cache.invalidate(&group_jid);
        Ok(true)
    }

    #[napi]
    pub async fn group_leave(&self, group_jid: String) -> Result<bool> {
        let nt = self.with_transport().await?;
        group_leave(&self.iq, &nt, &group_jid)
            .await
            .map_err(Error::from_reason)?;
        self.group_cache.invalidate(&group_jid);
        Ok(true)
    }

    #[napi]
    pub async fn group_invite_code(&self, group_jid: String, revoke: Option<bool>) -> Result<String> {
        let nt = self.with_transport().await?;
        group_invite_code(&self.iq, &nt, &group_jid, revoke.unwrap_or(false))
            .await
            .map_err(Error::from_reason)
    }

    #[napi]
    pub async fn group_accept_invite(&self, code: String) -> Result<String> {
        let nt = self.with_transport().await?;
        group_accept_invite(&self.iq, &nt, &code)
            .await
            .map_err(Error::from_reason)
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

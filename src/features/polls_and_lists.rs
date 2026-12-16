use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use prost::Message;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

use crate::socket::frame::{BinaryNode, NodeContent};
use crate::socket::noise::wa_proto;
use crate::store::sqlite::StoredPollInfo;

use super::multidevice::DeviceCache;

pub fn decrypt_poll_vote(
    poll_info: &StoredPollInfo,
    poll_msg_id: &str,
    voter_jid: &str,
    enc_payload: &[u8],
    enc_iv: &[u8],
) -> Result<Vec<String>, String> {
    if enc_iv.len() != 12 {
        return Err("IV de encuesta inválido".into());
    }

    let creator_base = DeviceCache::normalize_base_jid(&poll_info.creator_jid);
    let voter_base = DeviceCache::normalize_base_jid(voter_jid);

    let mut sign_info = Vec::new();
    sign_info.extend_from_slice(poll_msg_id.as_bytes());
    sign_info.extend_from_slice(creator_base.as_bytes());
    sign_info.extend_from_slice(voter_base.as_bytes());
    sign_info.extend_from_slice(b"Poll Vote");
    sign_info.push(0x01);

    let hk = Hkdf::<Sha256>::new(None, &poll_info.secret);
    let mut use_case_secret = [0u8; 32];
    hk.expand(&sign_info, &mut use_case_secret)
        .map_err(|_| "Error HKDF en encuesta")?;

    let aad = format!("{}\0{}", poll_msg_id, voter_base);
    let cipher = Aes256Gcm::new_from_slice(&use_case_secret).map_err(|_| "Clave GCM inválida")?;
    let nonce = Nonce::from_slice(enc_iv);

    let plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: enc_payload,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "Fallo descifrando voto de encuesta")?;

    let vote_proto = wa_proto::PollVoteMessage::decode(&plain[..]).map_err(|e| e.to_string())?;

    let mut hash_map: HashMap<[u8; 32], String> = HashMap::new();
    for opt in &poll_info.options {
        let mut h = [0u8; 32];
        h.copy_from_slice(&Sha256::digest(opt.as_bytes()));
        hash_map.insert(h, opt.clone());
    }

    let mut selected = Vec::new();
    for hash_bytes in vote_proto.selected_options {
        if hash_bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&hash_bytes);
            if let Some(opt_name) = hash_map.get(&arr) {
                selected.push(opt_name.clone());
            }
        }
    }

    Ok(selected)
}

pub fn build_list_message(
    title: &str,
    body: &str,
    footer: &str,
    button_text: &str,
    sections_json: &str,
) -> Result<(wa_proto::Message, Vec<BinaryNode>), String> {
    let sections_val: serde_json::Value =
        serde_json::from_str(sections_json).map_err(|e| e.to_string())?;

    let params_json = serde_json::json!({
        "title": button_text,
        "sections": sections_val
    })
    .to_string();

    let native_btn = wa_proto::interactive_message::native_flow_message::NativeFlowButton {
        name: "single_select".to_string(),
        button_params_json: params_json,
    };

    let interactive = wa_proto::InteractiveMessage {
        header: Some(Box::new(wa_proto::interactive_message::Header {
            title: title.to_string(),
            subtitle: String::new(),
            has_media_attachment: false,
            image_message: None,
        })),
        body: Some(wa_proto::interactive_message::Body {
            text: body.to_string(),
        }),
        footer: Some(wa_proto::interactive_message::Footer {
            text: footer.to_string(),
        }),
        native_flow_message: Some(wa_proto::interactive_message::NativeFlowMessage {
            buttons: vec![native_btn],
            message_params_json: String::new(),
            message_version: 1,
        }),
        carousel_message: None,
        context_info: None,
    };

    let inner = wa_proto::Message {
        interactive_message: Some(Box::new(interactive)),
        ..Default::default()
    };

    let wrapped = wa_proto::Message {
        view_once_message: Some(Box::new(wa_proto::FutureProofMessage {
            message: Some(Box::new(inner)),
        })),
        ..Default::default()
    };

    let biz_node = build_interactive_biz_node("mpm");
    Ok((wrapped, vec![biz_node]))
}

pub fn build_carousel_message(
    body: &str,
    footer: &str,
    cards_json: &str,
) -> Result<(wa_proto::Message, Vec<BinaryNode>), String> {
    let cards_val: Vec<serde_json::Value> =
        serde_json::from_str(cards_json).map_err(|e| e.to_string())?;

    let mut cards = Vec::with_capacity(cards_val.len());
    for card in cards_val {
        let c_title = card["title"].as_str().unwrap_or("").to_string();
        let c_body = card["body"].as_str().unwrap_or("").to_string();
        let c_footer = card["footer"].as_str().unwrap_or("").to_string();

        let mut btns = Vec::new();
        if let Some(arr) = card["buttons"].as_array() {
            for b in arr {
                let b_type = b["type"].as_str().unwrap_or("reply");
                let text = b["text"].as_str().unwrap_or("");
                let (name, p_json) = match b_type {
                    "url" => (
                        "cta_url".to_string(),
                        serde_json::json!({
                            "display_text": text,
                            "url": b["url"].as_str().unwrap_or(""),
                            "merchant_url": ""
                        })
                        .to_string(),
                    ),
                    "copy" => (
                        "cta_copy".to_string(),
                        serde_json::json!({
                            "display_text": text,
                            "copy_code": b["copyCode"].as_str().unwrap_or("")
                        })
                        .to_string(),
                    ),
                    _ => (
                        "quick_reply".to_string(),
                        serde_json::json!({
                            "display_text": text,
                            "id": b["id"].as_str().unwrap_or("btn_1")
                        })
                        .to_string(),
                    ),
                };
                btns.push(
                    wa_proto::interactive_message::native_flow_message::NativeFlowButton {
                        name,
                        button_params_json: p_json,
                    },
                );
            }
        }

        cards.push(wa_proto::InteractiveMessage {
            header: Some(Box::new(wa_proto::interactive_message::Header {
                title: c_title,
                subtitle: String::new(),
                has_media_attachment: false,
                image_message: None,
            })),
            body: Some(wa_proto::interactive_message::Body { text: c_body }),
            footer: Some(wa_proto::interactive_message::Footer { text: c_footer }),
            native_flow_message: Some(wa_proto::interactive_message::NativeFlowMessage {
                buttons: btns,
                message_params_json: String::new(),
                message_version: 1,
            }),
            carousel_message: None,
            context_info: None,
        });
    }

    let interactive = wa_proto::InteractiveMessage {
        header: None,
        body: Some(wa_proto::interactive_message::Body {
            text: body.to_string(),
        }),
        footer: Some(wa_proto::interactive_message::Footer {
            text: footer.to_string(),
        }),
        native_flow_message: None,
        carousel_message: Some(wa_proto::interactive_message::CarouselMessage {
            cards,
            message_version: 1,
        }),
        context_info: None,
    };

    let inner = wa_proto::Message {
        interactive_message: Some(Box::new(interactive)),
        ..Default::default()
    };

    let wrapped = wa_proto::Message {
        view_once_message: Some(Box::new(wa_proto::FutureProofMessage {
            message: Some(Box::new(inner)),
        })),
        ..Default::default()
    };

    let biz_node = build_interactive_biz_node("mpm");
    Ok((wrapped, vec![biz_node]))
}

pub fn build_interactive_biz_node(flow_name: &str) -> BinaryNode {
    let mut native_flow_attrs = HashMap::new();
    native_flow_attrs.insert("name".into(), flow_name.into());

    BinaryNode {
        tag: "biz".into(),
        attrs: HashMap::new(),
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "interactive".into(),
            attrs: {
                let mut a = HashMap::new();
                a.insert("type".into(), "native_flow".into());
                a.insert("v".into(), "1".into());
                a
            },
            content: Some(NodeContent::Children(vec![BinaryNode {
                tag: "native_flow".into(),
                attrs: native_flow_attrs,
                content: None,
            }])),
        }])),
    }
}

use prost::Message;
use serde::Serialize;
use std::collections::HashMap;

use crate::socket::frame::{BinaryNode, NodeContent};
use crate::socket::noise::wa_proto;

#[derive(Serialize)]
pub struct ButtonItem {
    pub button_type: String,
    pub display_text: String,
    pub id: Option<String>,
    pub url: Option<String>,
    pub copy_code: Option<String>,
    pub phone_number: Option<String>,
}

pub fn build_native_buttons_message(
    title: &str,
    body: &str,
    footer: &str,
    buttons: Vec<ButtonItem>,
) -> (wa_proto::Message, Vec<BinaryNode>) {
    let mut native_buttons = Vec::with_capacity(buttons.len());

    for btn in buttons {
        let (name, params_json) = match btn.button_type.as_str() {
            "url" => (
                "cta_url".to_string(),
                serde_json::json!({
                    "display_text": btn.display_text,
                    "url": btn.url.unwrap_or_default(),
                    "merchant_url": ""
                })
                .to_string(),
            ),
            "copy" => (
                "cta_copy".to_string(),
                serde_json::json!({
                    "display_text": btn.display_text,
                    "copy_code": btn.copy_code.unwrap_or_default()
                })
                .to_string(),
            ),
            "call" => (
                "cta_call".to_string(),
                serde_json::json!({
                    "display_text": btn.display_text,
                    "phone_number": btn.phone_number.unwrap_or_default()
                })
                .to_string(),
            ),
            _ => (
                "quick_reply".to_string(),
                serde_json::json!({
                    "display_text": btn.display_text,
                    "id": btn.id.unwrap_or_else(|| "btn_1".into())
                })
                .to_string(),
            ),
        };

        native_buttons.push(wa_proto::interactive_message::native_flow_message::NativeFlowButton {
            name,
            button_params_json: params_json,
        });
    }

    let interactive = wa_proto::InteractiveMessage {
        header: Some(Box::new(wa_proto::interactive_message::Header {
            title: title.to_string(),
            subtitle: String::new(),
            has_media_attachment: false,
            image_message: None,
            ..Default::default()
        })),
        body: Some(wa_proto::interactive_message::Body {
            text: body.to_string(),
        }),
        footer: Some(wa_proto::interactive_message::Footer {
            text: footer.to_string(),
        }),
        native_flow_message: Some(wa_proto::interactive_message::NativeFlowMessage {
            buttons: native_buttons,
            message_params_json: String::new(),
            message_version: 1,
        }),
        carousel_message: None,
        context_info: None,
        ..Default::default()
    };

    let inner = wa_proto::Message {
        interactive_message: Some(Box::new(interactive)),
        ..Default::default()
    };

    let wrapped = wa_proto::Message {
        view_once_message: Some(Box::new(wa_proto::FutureProofMessage {
            message: Some(Box::new(inner)),
            ..Default::default()
        })),
        ..Default::default()
    };

    let mut native_flow_attrs = HashMap::new();
    native_flow_attrs.insert("name".into(), "mpm".into());

    let biz_node = BinaryNode {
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
    };

    (wrapped, vec![biz_node])
}

pub fn encode_proto_padded(msg: &wa_proto::Message) -> Vec<u8> {
    let mut raw = msg.encode_to_vec();
    let pad_len = (rand::random::<u8>() & 0x0F) + 1;
    raw.extend(std::iter::repeat(pad_len).take(pad_len as usize));
    raw
}

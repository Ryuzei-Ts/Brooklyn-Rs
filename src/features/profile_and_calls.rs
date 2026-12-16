use bytes::BytesMut;
use image::imageops::FilterType;
use image::ImageFormat;
use std::collections::HashMap;
use std::io::Cursor;

use crate::socket::frame::{encode_node, BinaryNode, NodeContent};
use crate::socket::iq::IqManager;
use crate::socket::noise::NoiseTransport;

fn normalize_profile_jpeg(raw: &[u8]) -> Result<Vec<u8>, String> {
    let img = image::load_from_memory(raw).map_err(|e| e.to_string())?;
    let square = img.resize_to_fill(640, 640, FilterType::Lanczos3);
    let mut out = Cursor::new(Vec::with_capacity(32768));
    square
        .write_to(&mut out, ImageFormat::Jpeg)
        .map_err(|e| e.to_string())?;
    Ok(out.into_inner())
}

pub async fn set_profile_picture(
    iq: &IqManager,
    transport: &NoiseTransport,
    target_jid: Option<&str>,
    image_bytes: Vec<u8>,
) -> Result<String, String> {
    let jpeg_bytes = normalize_profile_jpeg(&image_bytes).unwrap_or(image_bytes);

    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "s.whatsapp.net".into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "w:profile:picture".into());
    if let Some(target) = target_jid {
        iq_attrs.insert("target".into(), target.to_string());
    }

    let mut pic_attrs = HashMap::new();
    pic_attrs.insert("type".into(), "image".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "picture".into(),
            attrs: pic_attrs,
            content: Some(NodeContent::Bytes(jpeg_bytes)),
        }])),
    };

    let resp = iq.query(transport, node, 20).await?;
    if let Some(NodeContent::Children(children)) = &resp.content {
        if let Some(pic) = children.iter().find(|n| n.tag == "picture") {
            if let Some(id) = pic.attrs.get("id") {
                return Ok(id.clone());
            }
        }
    }
    Ok("updated".to_string())
}

pub async fn remove_profile_picture(
    iq: &IqManager,
    transport: &NoiseTransport,
    target_jid: Option<&str>,
) -> Result<(), String> {
    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "s.whatsapp.net".into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "w:profile:picture".into());
    if let Some(target) = target_jid {
        iq_attrs.insert("target".into(), target.to_string());
    }

    let mut pic_attrs = HashMap::new();
    pic_attrs.insert("type".into(), "image".into());

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "picture".into(),
            attrs: pic_attrs,
            content: None,
        }])),
    };

    iq.query(transport, node, 15).await?;
    Ok(())
}

pub async fn reject_incoming_call(
    transport: &NoiseTransport,
    call_node: &BinaryNode,
) -> Result<Option<(String, String, bool)>, String> {
    if call_node.tag != "call" {
        return Ok(None);
    }

    let from = match call_node.attrs.get("from") {
        Some(f) => f.clone(),
        None => return Ok(None),
    };

    let children = match &call_node.content {
        Some(NodeContent::Children(c)) => c,
        _ => return Ok(None),
    };

    let offer = match children.iter().find(|n| n.tag == "offer") {
        Some(o) => o,
        None => return Ok(None),
    };

    let call_id = offer.attrs.get("call-id").cloned().unwrap_or_default();
    let call_creator = offer
        .attrs
        .get("call-creator")
        .cloned()
        .unwrap_or_else(|| from.clone());

    let is_video = if let Some(NodeContent::Children(offer_children)) = &offer.content {
        offer_children.iter().any(|n| n.tag == "video")
    } else {
        false
    };

    let mut reject_attrs = HashMap::new();
    reject_attrs.insert("call-id".into(), call_id.clone());
    reject_attrs.insert("call-creator".into(), call_creator);
    reject_attrs.insert("count".into(), "0".into());

    let mut call_attrs = HashMap::new();
    call_attrs.insert("to".into(), from.clone());
    call_attrs.insert("id".into(), IqManager::generate_id());

    let reject_node = BinaryNode {
        tag: "call".into(),
        attrs: call_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "reject".into(),
            attrs: reject_attrs,
            content: None,
        }])),
    };

    let mut buf = BytesMut::with_capacity(256);
    encode_node(&reject_node, &mut buf);
    transport
        .send_encrypted(&buf)
        .await
        .map_err(|e| e.to_string())?;

    Ok(Some((from, call_id, is_video)))
}

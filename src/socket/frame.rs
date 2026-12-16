use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct BinaryNode {
    pub tag: String,
    pub attrs: HashMap<String, String>,
    pub content: Option<NodeContent>,
}

#[derive(Debug, Clone)]
pub enum NodeContent {
    Children(Vec<BinaryNode>),
    Bytes(Vec<u8>),
    String(String),
}

const SINGLE_BYTE_TOKENS: &[&str] = &[
    "", "xmlstreamstart", "xmlstreamend", "s.whatsapp.net", "type", "participant",
    "from", "receipt", "id", "broadcast", "status", "message", "notification",
    "notify", "to", "jid", "user", "class", "offline", "mediatype", "enc",
    "skmsg", "off_cnt", "xmlns", "result", "media_conn", "read", "ack",
    "iq", "error", "code", "text", "success", "failure", "ok", "true", "false",
];

pub fn encode_node(node: &BinaryNode, buf: &mut BytesMut) {
    let list_size = 1 + (node.attrs.len() * 2) + if node.content.is_some() { 1 } else { 0 };
    write_list_start(list_size, buf);
    write_string(&node.tag, buf);

    for (k, v) in &node.attrs {
        write_string(k, buf);
        write_string(v, buf);
    }

    if let Some(content) = &node.content {
        match content {
            NodeContent::String(s) => write_string(s, buf),
            NodeContent::Bytes(b) => write_bytes(b, buf),
            NodeContent::Children(children) => {
                write_list_start(children.len(), buf);
                for child in children {
                    encode_node(child, buf);
                }
            }
        }
    }
}

fn write_list_start(len: usize, buf: &mut BytesMut) {
    if len == 0 {
        buf.put_u8(0);
    } else if len < 256 {
        buf.put_u8(248);
        buf.put_u8(len as u8);
    } else {
        buf.put_u8(249);
        buf.put_u16(len as u16);
    }
}

fn write_string(s: &str, buf: &mut BytesMut) {
    if let Some(idx) = SINGLE_BYTE_TOKENS.iter().position(|&t| t == s) {
        if idx > 0 {
            buf.put_u8(idx as u8);
            return;
        }
    }
    write_bytes(s.as_bytes(), buf);
}

fn write_bytes(data: &[u8], buf: &mut BytesMut) {
    let len = data.len();
    if len < 256 {
        buf.put_u8(252);
        buf.put_u8(len as u8);
    } else if len < 1048576 {
        buf.put_u8(253);
        buf.put_u8(((len >> 16) & 0xFF) as u8);
        buf.put_u16((len & 0xFFFF) as u16);
    } else {
        buf.put_u8(254);
        buf.put_u32(len as u32);
    }
    buf.put_slice(data);
}

pub fn decode_node(buf: &mut Bytes) -> Result<BinaryNode, String> {
    let list_size = read_list_size(buf)?;
    if list_size == 0 {
        return Err("Lista vacía".into());
    }

    let tag = read_string(buf)?;
    let attr_count = (list_size - 1) / 2;
    let mut attrs = HashMap::with_capacity(attr_count);

    for _ in 0..attr_count {
        let k = read_string(buf)?;
        let v = read_string(buf)?;
        attrs.insert(k, v);
    }

    let content = if list_size % 2 == 0 {
        let token = buf.get_u8();
        match token {
            248 | 249 => {
                let len = if token == 248 {
                    buf.get_u8() as usize
                } else {
                    buf.get_u16() as usize
                };
                let mut children = Vec::with_capacity(len);
                for _ in 0..len {
                    children.push(decode_node(buf)?);
                }
                Some(NodeContent::Children(children))
            }
            252 | 253 | 254 => {
                let data = read_raw_bytes(token, buf)?;
                Some(NodeContent::Bytes(data))
            }
            _ => {
                let s = resolve_token(token, buf)?;
                Some(NodeContent::String(s))
            }
        }
    } else {
        None
    };

    Ok(BinaryNode { tag, attrs, content })
}

fn read_list_size(buf: &mut Bytes) -> Result<usize, String> {
    if !buf.has_remaining() {
        return Err("Buffer insuficiente".into());
    }
    match buf.get_u8() {
        0 => Ok(0),
        248 => Ok(buf.get_u8() as usize),
        249 => Ok(buf.get_u16() as usize),
        _ => Err("Token de lista inválido".into()),
    }
}

fn read_string(buf: &mut Bytes) -> Result<String, String> {
    let token = buf.get_u8();
    resolve_token(token, buf)
}

fn resolve_token(token: u8, buf: &mut Bytes) -> Result<String, String> {
    if (token as usize) < SINGLE_BYTE_TOKENS.len() && token > 0 {
        return Ok(SINGLE_BYTE_TOKENS[token as usize].to_string());
    }
    let data = read_raw_bytes(token, buf)?;
    String::from_utf8(data).map_err(|_| "UTF-8 inválido".into())
}

fn read_raw_bytes(token: u8, buf: &mut Bytes) -> Result<Vec<u8>, String> {
    let len = match token {
        252 => buf.get_u8() as usize,
        253 => {
            let b1 = buf.get_u8() as usize;
            let b2 = buf.get_u16() as usize;
            (b1 << 16) | b2
        }
        254 => buf.get_u32() as usize,
        _ => return Err("Token binario desconocido".into()),
    };
    if buf.remaining() < len {
        return Err("Bytes incompletos".into());
    }
    Ok(buf.copy_to_bytes(len).to_vec())
}

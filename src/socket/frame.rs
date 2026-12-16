use bytes::{Buf, BufMut, Bytes, BytesMut};
use flate2::read::ZlibDecoder;
use std::collections::HashMap;
use std::io::Read;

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
    "g.us", "newsletter", "lid", "call", "chatstate", "composing", "recording",
    "paused", "presence", "available", "unavailable", "subscribe", "unsubscribe",
    "w:p", "w:g2", "w:m", "w:b", "w:stats", "w:profile:picture", "encrypt",
    "identity", "registration", "key", "value", "skey", "signature", "prekey",
    "digest", "list", "item", "get", "set", "delete", "add", "remove", "promote",
    "demote", "create", "subject", "description", "invite", "revoke", "join",
    "leave", "announce", "not_announce", "locked", "unlocked", "ephemeral",
    "expiration", "spam", "spam_list", "blocklist", "block", "unblock", "usync",
    "query", "contact", "side_list", "devices", "device-list", "device", "key-index-list",
    "pair-device", "pair-device-sign", "pair-success", "ref", "device-identity",
    "platform", "biz", "interactive", "native_flow", "v", "name", "buttons",
    "reaction", "server_id", "follow", "unfollow", "messages", "count", "before",
    "after", "picture", "preview", "url", "direct_path", "media_key", "file_sha256",
    "file_enc_sha256", "mimetype", "seconds", "height", "width", "image", "video",
    "audio", "ptt", "document", "sticker", "gif", "vcard", "location", "poll",
    "vote", "delivery", "played", "sender", "recipient", "t", "epoch", "phash",
    "verified_name", "verified_level", "serial", "business", "profile", "about",
    "privacy", "last", "online", "readreceipts", "groupadd", "all", "contacts",
    "none", "match_last", "disappearing_mode", "duration", "trigger", "initiated_by_me",
    "dirty", "bits", "account", "sync", "patch", "snapshot", "version", "collection",
    "regular", "regular_high", "regular_low", "critical_block", "critical_unblock_low",
    "app_state_sync_key_share", "app_state_sync_key_request", "history_sync",
    "protocol", "revoke_message", "edit", "pin", "unpin", "star", "unstar",
    "archive", "unarchive", "mute", "unmute", "clear", "mark_read", "mark_unread",
    "link_code_companion_reg", "link_code_pairing_wrapped_companion_ephemeral_pub",
    "companion_server_auth_key_pub", "companion_platform_id", "companion_platform_display",
    "link_code_pairing_nonce", "md", "raw", "category", "sub_category", "reason",
];

const DOUBLE_BYTE_TOKENS: &[&[&str]] = &[
    &[
        "120363", "status@broadcast", "call-creator", "call-id", "offer", "accept",
        "reject", "terminate", "transport", "relay", "encopt", "audio_duration",
        "video_duration", "capability", "ver", "net", "wifi", "cellular", "edge",
    ],
    &[
        "newsletter_metadata", "subscribers", "verification", "verified", "unverified",
        "role", "owner", "admin", "subscriber", "guest", "state", "active", "suspended",
        "geosuspended", "deleted", "thread_metadata", "creation_time", "invite_code",
    ],
    &[
        "catalog", "product", "product_id", "retailer_id", "currency", "price",
        "sale_price", "availability", "in_stock", "out_of_stock", "cart", "order",
        "order_id", "token", "subtotal", "tax", "shipping", "discount", "total",
    ],
    &[
        "payments", "upi", "pix", "bank", "credential", "transaction", "amount",
        "receiver", "sender_vpa", "receiver_vpa", "kyc", "merchant", "collect",
    ],
];

pub fn encode_node(node: &BinaryNode, buf: &mut BytesMut) {
    if buf.is_empty() {
        buf.put_u8(0);
    }
    encode_node_inner(node, buf);
}

fn encode_node_inner(node: &BinaryNode, buf: &mut BytesMut) {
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
                    encode_node_inner(child, buf);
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
        if idx > 0 && idx < 236 {
            buf.put_u8(idx as u8);
            return;
        }
    }

    for (dict_idx, dict) in DOUBLE_BYTE_TOKENS.iter().enumerate() {
        if let Some(word_idx) = dict.iter().position(|&t| t == s) {
            if word_idx < 256 {
                buf.put_u8((236 + dict_idx) as u8);
                buf.put_u8(word_idx as u8);
                return;
            }
        }
    }

    if let Some((user, server)) = s.split_once('@') {
        if !user.is_empty() && !server.is_empty() && !user.contains('@') {
            buf.put_u8(250);
            write_string(user, buf);
            write_string(server, buf);
            return;
        }
    }

    if s.len() <= 255 && !s.is_empty() {
        if s.chars().all(|c| c.is_ascii_digit() || c == '-' || c == '.') {
            write_packed_bytes(s, 255, buf);
            return;
        }
        if s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()) {
            write_packed_bytes(s, 251, buf);
            return;
        }
    }

    write_bytes(s.as_bytes(), buf);
}

fn write_packed_bytes(s: &str, token: u8, buf: &mut BytesMut) {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let rounded_len = (len + 1) / 2;
    let mut header = rounded_len as u8;
    if len % 2 != 0 {
        header |= 0x80;
    }

    buf.put_u8(token);
    buf.put_u8(header);

    for chunk in bytes.chunks(2) {
        let high = pack_nibble(chunk[0], token);
        let low = if chunk.len() > 1 {
            pack_nibble(chunk[1], token)
        } else {
            0x0F
        };
        buf.put_u8((high << 4) | low);
    }
}

fn pack_nibble(b: u8, token: u8) -> u8 {
    if token == 255 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'-' => 10,
            b'.' => 11,
            _ => 15,
        }
    } else {
        match b {
            b'0'..=b'9' => b - b'0',
            b'A'..=b'F' => b - b'A' + 10,
            _ => 15,
        }
    }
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
    if !buf.has_remaining() {
        return Err("Buffer vacío".into());
    }

    let flags = buf.get_u8();
    if (flags & 0x02) != 0 {
        let compressed = buf.copy_to_bytes(buf.remaining());
        let mut decoder = ZlibDecoder::new(compressed.as_ref());
        let mut decompressed = Vec::new();
        decoder
            .read_to_end(&mut decompressed)
            .map_err(|e| format!("Error descomprimiendo zlib: {e}"))?;
        let mut decomp_buf = Bytes::from(decompressed);
        decode_node_inner(&mut decomp_buf)
    } else {
        decode_node_inner(buf)
    }
}

fn decode_node_inner(buf: &mut Bytes) -> Result<BinaryNode, String> {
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
        if !buf.has_remaining() {
            return Err("Contenido faltante".into());
        }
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
                    children.push(decode_node_inner(buf)?);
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
    if !buf.has_remaining() {
        return Err("Buffer insuficiente para string".into());
    }
    let token = buf.get_u8();
    resolve_token(token, buf)
}

fn resolve_token(token: u8, buf: &mut Bytes) -> Result<String, String> {
    match token {
        1..=235 => {
            if (token as usize) < SINGLE_BYTE_TOKENS.len() {
                Ok(SINGLE_BYTE_TOKENS[token as usize].to_string())
            } else {
                Ok(String::new())
            }
        }
        236..=239 => {
            if !buf.has_remaining() {
                return Err("Falta segundo byte de token".into());
            }
            let dict_idx = (token - 236) as usize;
            let word_idx = buf.get_u8() as usize;
            if dict_idx < DOUBLE_BYTE_TOKENS.len() && word_idx < DOUBLE_BYTE_TOKENS[dict_idx].len() {
                Ok(DOUBLE_BYTE_TOKENS[dict_idx][word_idx].to_string())
            } else {
                Ok(String::new())
            }
        }
        250 => {
            let user = read_string(buf)?;
            let server = read_string(buf)?;
            Ok(format!("{}@{}", user, server))
        }
        251 | 255 => read_packed_bytes(token, buf),
        252 | 253 | 254 => {
            let data = read_raw_bytes(token, buf)?;
            String::from_utf8(data).map_err(|_| "UTF-8 inválido".into())
        }
        _ => Err(format!("Token desconocido: {}", token)),
    }
}

fn read_packed_bytes(token: u8, buf: &mut Bytes) -> Result<String, String> {
    if !buf.has_remaining() {
        return Err("Header empaquetado faltante".into());
    }
    let header = buf.get_u8();
    let odd = (header & 0x80) != 0;
    let byte_len = (header & 0x7F) as usize;

    if buf.remaining() < byte_len {
        return Err("Bytes empaquetados incompletos".into());
    }

    let mut out = String::with_capacity(byte_len * 2);
    for i in 0..byte_len {
        let b = buf.get_u8();
        let high = (b >> 4) & 0x0F;
        let low = b & 0x0F;
        out.push(unpack_nibble(high, token));
        if !(odd && i == byte_len - 1) {
            out.push(unpack_nibble(low, token));
        }
    }
    Ok(out)
}

fn unpack_nibble(nibble: u8, token: u8) -> char {
    if token == 255 {
        match nibble {
            0..=9 => (b'0' + nibble) as char,
            10 => '-',
            11 => '.',
            _ => '\0',
        }
    } else {
        match nibble {
            0..=9 => (b'0' + nibble) as char,
            10..=15 => (b'A' + (nibble - 10)) as char,
            _ => '\0',
        }
    }
}

fn read_raw_bytes(token: u8, buf: &mut Bytes) -> Result<Vec<u8>, String> {
    let len = match token {
        252 => {
            if !buf.has_remaining() {
                return Err("Longitud 252 faltante".into());
            }
            buf.get_u8() as usize
        }
        253 => {
            if buf.remaining() < 3 {
                return Err("Longitud 253 faltante".into());
            }
            let b1 = buf.get_u8() as usize;
            let b2 = buf.get_u16() as usize;
            (b1 << 16) | b2
        }
        254 => {
            if buf.remaining() < 4 {
                return Err("Longitud 254 faltante".into());
            }
            buf.get_u32() as usize
        }
        _ => return Err("Token binario desconocido".into()),
    };
    if buf.remaining() < len {
        return Err("Bytes incompletos".into());
    }
    Ok(buf.copy_to_bytes(len).to_vec())
}

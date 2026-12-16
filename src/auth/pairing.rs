use aes::Aes256;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use sha2::Sha256;
use std::collections::HashMap;

use crate::socket::frame::{BinaryNode, NodeContent};
use crate::store::sqlite::AuthCredentials;

type Aes256Ctr = ctr::Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const CROCKFORD_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTVWXYZ";

pub fn generate_pairing_code_request(
    phone_number: &str,
    creds: &AuthCredentials,
) -> Result<(String, BinaryNode), String> {
    let mut rng = rand::thread_rng();
    let mut code_bytes = [0u8; 5];
    rng.fill_bytes(&mut code_bytes);

    let mut code = String::with_capacity(8);
    let mut val: u64 = 0;
    for &b in &code_bytes {
        val = (val << 8) | (b as u64);
    }
    for i in (0..8).rev() {
        let idx = ((val >> (i * 5)) & 0x1F) as usize;
        code.push(CROCKFORD_ALPHABET[idx] as char);
    }

    let mut salt = [0u8; 32];
    let mut iv = [0u8; 16];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut iv);

    let mut derived_key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(code.as_bytes(), &salt, 2 << 16, &mut derived_key);

    let mut encrypted_ephemeral = creds.noise_public.clone();
    let mut cipher = Aes256Ctr::new(&derived_key.into(), &iv.into());
    cipher.apply_keystream(&mut encrypted_ephemeral);

    let mut wrapped = Vec::with_capacity(80);
    wrapped.extend_from_slice(&salt);
    wrapped.extend_from_slice(&iv);
    wrapped.extend_from_slice(&encrypted_ephemeral);

    let mut iq_attrs = HashMap::new();
    iq_attrs.insert("to".into(), "s.whatsapp.net".into());
    iq_attrs.insert("type".into(), "set".into());
    iq_attrs.insert("xmlns".into(), "md".into());
    iq_attrs.insert("id".into(), format!("pair-{}", rng.next_u32()));

    let mut reg_attrs = HashMap::new();
    reg_attrs.insert("jid".into(), format!("{}@s.whatsapp.net", phone_number));

    let node = BinaryNode {
        tag: "iq".into(),
        attrs: iq_attrs,
        content: Some(NodeContent::Children(vec![BinaryNode {
            tag: "link_code_companion_reg".into(),
            attrs: reg_attrs,
            content: Some(NodeContent::Children(vec![
                BinaryNode {
                    tag: "link_code_pairing_wrapped_companion_ephemeral_pub".into(),
                    attrs: HashMap::new(),
                    content: Some(NodeContent::Bytes(wrapped)),
                },
                BinaryNode {
                    tag: "companion_server_auth_key_pub".into(),
                    attrs: HashMap::new(),
                    content: Some(NodeContent::Bytes(creds.noise_public.clone())),
                },
                BinaryNode {
                    tag: "companion_platform_id".into(),
                    attrs: HashMap::new(),
                    content: Some(NodeContent::String("1".into())),
                },
                BinaryNode {
                    tag: "companion_platform_display".into(),
                    attrs: HashMap::new(),
                    content: Some(NodeContent::String("Chrome (Linux)".into())),
                },
                BinaryNode {
                    tag: "link_code_pairing_nonce".into(),
                    attrs: HashMap::new(),
                    content: Some(NodeContent::String("0".into())),
                },
            ])),
        }])),
    };

    Ok((code, node))
}

pub fn verify_pair_device_sign(
    adv_secret_key: &[u8],
    details_bytes: &[u8],
    hmac_signature: &[u8],
) -> bool {
    let mut mac = HmacSha256::new_from_slice(adv_secret_key).unwrap();
    mac.update(details_bytes);
    mac.verify_slice(hmac_signature).is_ok()
}

pub fn encode_qr_payload(ref_token: &str, creds: &AuthCredentials) -> String {
    format!(
        "{},{},{},{}",
        ref_token,
        BASE64.encode(&creds.noise_public),
        BASE64.encode(&creds.identity_public),
        BASE64.encode(&creds.adv_secret_key)
    )
}

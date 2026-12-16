use aes::Aes256;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Copy, Debug)]
pub enum MediaType {
    Image,
    Video,
    Audio,
    Document,
    Sticker,
}

impl MediaType {
    pub fn hkdf_info(&self) -> &'static [u8] {
        match self {
            MediaType::Image => b"WhatsApp Image Keys",
            MediaType::Video => b"WhatsApp Video Keys",
            MediaType::Audio => b"WhatsApp Audio Keys",
            MediaType::Document => b"WhatsApp Document Keys",
            MediaType::Sticker => b"WhatsApp Image Keys",
        }
    }
}

pub struct EncryptedMedia {
    pub enc_file: Vec<u8>,
    pub media_key: [u8; 32],
    pub file_sha256: [u8; 32],
    pub file_enc_sha256: [u8; 32],
}

pub fn derive_media_keys(
    media_key: &[u8; 32],
    media_type: MediaType,
) -> Result<([u8; 16], [u8; 32], [u8; 32]), String> {
    let hk = Hkdf::<Sha256>::new(None, media_key);
    let mut expanded = [0u8; 112];
    hk.expand(media_type.hkdf_info(), &mut expanded)
        .map_err(|_| "Error en HKDF de media".to_string())?;

    let mut iv = [0u8; 16];
    let mut cipher_key = [0u8; 32];
    let mut mac_key = [0u8; 32];

    iv.copy_from_slice(&expanded[0..16]);
    cipher_key.copy_from_slice(&expanded[16..48]);
    mac_key.copy_from_slice(&expanded[48..80]);

    Ok((iv, cipher_key, mac_key))
}

pub fn encrypt_media(
    raw_data: &[u8],
    media_key: &[u8; 32],
    media_type: MediaType,
) -> Result<EncryptedMedia, String> {
    let file_sha256: [u8; 32] = Sha256::digest(raw_data).into();
    let (iv, cipher_key, mac_key) = derive_media_keys(media_key, media_type)?;

    let cipher = Aes256CbcEnc::new_from_slices(&cipher_key, &iv)
        .map_err(|_| "Error inicializando AES-256-CBC".to_string())?;
    let padded_len = ((raw_data.len() / 16) + 1) * 16;
    let mut ciphertext = vec![0u8; padded_len];
    let ct = cipher
        .encrypt_padded_b2b_mut::<Pkcs7>(raw_data, &mut ciphertext)
        .map_err(|_| "Error cifrando media con AES-256-CBC".to_string())?;
    let ct_len = ct.len();
    ciphertext.truncate(ct_len);

    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(&mac_key).map_err(|_| "Clave HMAC inválida".to_string())?;
    mac.update(&iv);
    mac.update(&ciphertext);
    let full_mac = mac.finalize().into_bytes();
    let mac10 = &full_mac[..10];

    let mut encrypted_with_mac = Vec::with_capacity(ciphertext.len() + 10);
    encrypted_with_mac.extend_from_slice(&ciphertext);
    encrypted_with_mac.extend_from_slice(mac10);

    let file_enc_sha256: [u8; 32] = Sha256::digest(&encrypted_with_mac).into();

    Ok(EncryptedMedia {
        enc_file: encrypted_with_mac,
        media_key: *media_key,
        file_sha256,
        file_enc_sha256,
    })
}

pub fn decrypt_media(
    enc_data: &[u8],
    media_key: &[u8; 32],
    media_type: MediaType,
) -> Result<Vec<u8>, String> {
    if enc_data.len() <= 10 {
        return Err("Datos cifrados demasiado cortos".to_string());
    }
    let split_at = enc_data.len() - 10;
    let ciphertext = &enc_data[..split_at];
    let mac10 = &enc_data[split_at..];

    let (iv, cipher_key, mac_key) = derive_media_keys(media_key, media_type)?;

    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(&mac_key).map_err(|_| "Clave HMAC inválida".to_string())?;
    mac.update(&iv);
    mac.update(ciphertext);
    mac.verify_slice(mac10)
        .map_err(|_| "HMAC inválido en descarga multimedia".to_string())?;

    let cipher = Aes256CbcDec::new_from_slices(&cipher_key, &iv)
        .map_err(|_| "Error inicializando AES-256-CBC decrypt".to_string())?;
    let mut buf = ciphertext.to_vec();
    let plaintext = cipher
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| "Error de padding al descifrar media".to_string())?;
    Ok(plaintext.to_vec())
}

#[allow(dead_code)]
fn _sha512_check(b: &[u8]) -> [u8; 64] {
    Sha512::digest(b).into()
}

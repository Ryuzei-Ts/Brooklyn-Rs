use aes::Aes256;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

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
            MediaType::Image | MediaType::Sticker => b"WhatsApp Image Keys",
            MediaType::Video => b"WhatsApp Video Keys",
            MediaType::Audio => b"WhatsApp Audio Keys",
            MediaType::Document => b"WhatsApp Document Keys",
        }
    }
}

pub struct EncryptedMedia {
    pub enc_file: Vec<u8>,
    pub media_key: [u8; 32],
    pub file_sha256: [u8; 32],
    pub file_enc_sha256: [u8; 32],
}

pub fn encrypt_media(raw_data: &[u8], media_type: MediaType) -> EncryptedMedia {
    let mut media_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut media_key);

    let hk = Hkdf::<Sha256>::new(None, &media_key);
    let mut expanded = [0u8; 112];
    hk.expand(media_type.hkdf_info(), &mut expanded).unwrap();

    let iv = &expanded[0..16];
    let cipher_key = &expanded[16..48];
    let mac_key = &expanded[48..80];

    let mut file_sha256 = [0u8; 32];
    file_sha256.copy_from_slice(&Sha256::digest(raw_data));

    let cipher = Aes256CbcEnc::new_from_slices(cipher_key, iv).unwrap();
    let ciphertext = cipher.encrypt_padded_vec_mut::<Pkcs7>(raw_data);

    let mut mac = HmacSha256::new_from_slice(mac_key).unwrap();
    mac.update(iv);
    mac.update(&ciphertext);
    let mac_tag = &mac.finalize().into_bytes()[..10];

    let mut enc_file = Vec::with_capacity(ciphertext.len() + 10);
    enc_file.extend_from_slice(&ciphertext);
    enc_file.extend_from_slice(mac_tag);

    let mut file_enc_sha256 = [0u8; 32];
    file_enc_sha256.copy_from_slice(&Sha256::digest(&enc_file));

    EncryptedMedia {
        enc_file,
        media_key,
        file_sha256,
        file_enc_sha256,
    }
}

pub fn decrypt_media(
    enc_data: &[u8],
    media_key: &[u8; 32],
    media_type: MediaType,
) -> Result<Vec<u8>, String> {
    if enc_data.len() < 10 {
        return Err("Archivo cifrado inválido".into());
    }

    let (ciphertext, mac_tag) = enc_data.split_at(enc_data.len() - 10);

    let hk = Hkdf::<Sha256>::new(None, media_key);
    let mut expanded = [0u8; 112];
    hk.expand(media_type.hkdf_info(), &mut expanded)
        .map_err(|_| "Error HKDF")?;

    let iv = &expanded[0..16];
    let cipher_key = &expanded[16..48];
    let mac_key = &expanded[48..80];

    let mut mac = HmacSha256::new_from_slice(mac_key).unwrap();
    mac.update(iv);
    mac.update(ciphertext);
    let expected_mac = &mac.finalize().into_bytes()[..10];

    if expected_mac != mac_tag {
        return Err("MAC inválido: archivo corrupto".into());
    }

    let cipher = Aes256CbcDec::new_from_slices(cipher_key, iv).unwrap();
    cipher
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| "Error al descifrar AES-CBC".into())
}

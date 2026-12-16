use aes::Aes256;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::Scalar;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use prost::Message;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashMap;
use x25519_dalek::{PublicKey, StaticSecret};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const SIGNAL_VERSION: u8 = 0x33;
const WHISPER_INFO: &[u8] = b"WhisperText";
const RATCHET_INFO: &[u8] = b"WhisperRatchet";
const GROUP_INFO: &[u8] = b"WhisperGroup";

fn aes256_cbc_encrypt_pkcs7(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes256CbcEnc::new_from_slices(key, iv).map_err(|_| "IV inválido")?;
    let padded_len = ((plaintext.len() / 16) + 1) * 16;
    let mut out = vec![0u8; padded_len];
    let ct = cipher
        .encrypt_padded_b2b_mut::<Pkcs7>(plaintext, &mut out)
        .map_err(|_| "Error cifrando AES-CBC")?;
    let len = ct.len();
    out.truncate(len);
    Ok(out)
}

fn aes256_cbc_decrypt_pkcs7(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    err_msg: &str,
) -> Result<Vec<u8>, String> {
    let cipher = Aes256CbcDec::new_from_slices(key, iv).map_err(|_| "IV inválido")?;
    let mut buf = ciphertext.to_vec();
    let pt = cipher
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| err_msg.to_string())?;
    Ok(pt.to_vec())
}

#[derive(Clone, PartialEq, Message)]
pub struct SignalMessageProto {
    #[prost(bytes = "vec", tag = "1")]
    pub ratchet_key: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub counter: u32,
    #[prost(uint32, tag = "3")]
    pub previous_counter: u32,
    #[prost(bytes = "vec", tag = "4")]
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PreKeySignalMessageProto {
    #[prost(uint32, tag = "5")]
    pub registration_id: u32,
    #[prost(uint32, tag = "1")]
    pub pre_key_id: u32,
    #[prost(uint32, tag = "6")]
    pub signed_pre_key_id: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub base_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub identity_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub message: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SenderKeyMessageProto {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(uint32, tag = "2")]
    pub iteration: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SenderKeyDistributionMessageProto {
    #[prost(uint32, tag = "1")]
    pub id: u32,
    #[prost(uint32, tag = "2")]
    pub iteration: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub chain_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub signing_key: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct KeyPair {
    pub private: [u8; 32],
    pub public: [u8; 32],
}

impl KeyPair {
    pub fn generate() -> Self {
        let mut priv_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut priv_bytes);
        let secret = StaticSecret::from(priv_bytes);
        let public = PublicKey::from(&secret).to_bytes();
        Self {
            private: secret.to_bytes(),
            public,
        }
    }

    pub fn dh(&self, their_public: &[u8; 32]) -> [u8; 32] {
        let secret = StaticSecret::from(self.private);
        let pub_key = PublicKey::from(*their_public);
        secret.diffie_hellman(&pub_key).to_bytes()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PreKeyBundle {
    pub registration_id: u32,
    pub pre_key_id: Option<u32>,
    pub pre_key_public: Option<[u8; 32]>,
    pub signed_pre_key_id: u32,
    pub signed_pre_key_public: [u8; 32],
    pub identity_key: [u8; 32],
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ChainState {
    pub chain_key: [u8; 32],
    pub index: u32,
    pub message_keys: HashMap<u32, Vec<u8>>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub root_key: [u8; 32],
    pub local_identity: KeyPair,
    pub remote_identity: [u8; 32],
    pub local_ratchet: KeyPair,
    pub remote_ratchet: Option<[u8; 32]>,
    pub send_chain: Option<ChainState>,
    pub recv_chains: HashMap<[u8; 32], ChainState>,
    pub previous_counter: u32,
    pub pending_pre_key: Option<(u32, u32, [u8; 32], u32)>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SenderKeyRecord {
    pub key_id: u32,
    pub iteration: u32,
    pub chain_key: [u8; 32],
    pub signing_private: Option<[u8; 32]>,
    pub signing_public: [u8; 32],
    pub message_keys: HashMap<u32, Vec<u8>>,
}

fn kdf_rk(root_key: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(root_key), dh_out);
    let mut okm = [0u8; 64];
    hk.expand(RATCHET_INFO, &mut okm).unwrap();
    let mut new_rk = [0u8; 32];
    let mut new_ck = [0u8; 32];
    new_rk.copy_from_slice(&okm[..32]);
    new_ck.copy_from_slice(&okm[32..]);
    (new_rk, new_ck)
}

fn kdf_ck(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 80]) {
    let mut mac_msg = HmacSha256::new_from_slice(chain_key).unwrap();
    mac_msg.update(&[0x01]);
    let msg_seed = mac_msg.finalize().into_bytes();

    let mut mac_next = HmacSha256::new_from_slice(chain_key).unwrap();
    mac_next.update(&[0x02]);
    let next_bytes = mac_next.finalize().into_bytes();

    let mut next_ck = [0u8; 32];
    next_ck.copy_from_slice(&next_bytes);

    let hk = Hkdf::<Sha256>::new(None, &msg_seed);
    let mut msg_keys = [0u8; 80];
    hk.expand(WHISPER_INFO, &mut msg_keys).unwrap();

    (next_ck, msg_keys)
}

fn kdf_sender_key(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 48]) {
    let mut mac_msg = HmacSha256::new_from_slice(chain_key).unwrap();
    mac_msg.update(&[0x01]);
    let msg_seed = mac_msg.finalize().into_bytes();

    let mut mac_next = HmacSha256::new_from_slice(chain_key).unwrap();
    mac_next.update(&[0x02]);
    let next_bytes = mac_next.finalize().into_bytes();

    let mut next_ck = [0u8; 32];
    next_ck.copy_from_slice(&next_bytes);

    let hk = Hkdf::<Sha256>::new(None, &msg_seed);
    let mut derived = [0u8; 48];
    hk.expand(GROUP_INFO, &mut derived).unwrap();

    (next_ck, derived)
}

fn compute_mac(
    mac_key: &[u8; 32],
    sender_identity: &[u8; 32],
    receiver_identity: &[u8; 32],
    serialized: &[u8],
) -> [u8; 8] {
    let mut mac = HmacSha256::new_from_slice(mac_key).unwrap();
    mac.update(&[0x05]);
    mac.update(sender_identity);
    mac.update(&[0x05]);
    mac.update(receiver_identity);
    mac.update(serialized);
    let res = mac.finalize().into_bytes();
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&res[..8]);
    tag
}

pub fn sign_xeddsa(private_key: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let mut clamped = *private_key;
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;

    let mut a = Scalar::from_bytes_mod_order(clamped);
    let mut ed_pub = &a * ED25519_BASEPOINT_TABLE;
    let mut a_bytes = ed_pub.compress().to_bytes();

    if (a_bytes[31] & 0x80) != 0 {
        a = -a;
        ed_pub = -ed_pub;
        a_bytes = ed_pub.compress().to_bytes();
    }

    let mut z = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut z);

    let mut prefix = [0xFFu8; 32];
    prefix[0] = 0xFE;

    let mut h1 = Sha512::new();
    h1.update(prefix);
    h1.update(a.to_bytes());
    h1.update(message);
    h1.update(z);
    let r = Scalar::from_hash(h1);

    let r_point = &r * ED25519_BASEPOINT_TABLE;
    let r_bytes = r_point.compress().to_bytes();

    let mut h2 = Sha512::new();
    h2.update(r_bytes);
    h2.update(a_bytes);
    h2.update(message);
    let h = Scalar::from_hash(h2);

    let s = r + (h * a);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(&s.to_bytes());
    sig
}

pub fn verify_xeddsa(public_key: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != 64 {
        return false;
    }

    let mont = MontgomeryPoint(*public_key);
    let ed_pub = match mont.to_edwards(0) {
        Some(p) => p,
        None => return false,
    };
    let a_bytes = ed_pub.compress().to_bytes();

    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);

    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&signature[32..64]);

    let s = match Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) {
        Some(sc) => sc,
        None => return false,
    };

    let mut h_hasher = Sha512::new();
    h_hasher.update(r_bytes);
    h_hasher.update(a_bytes);
    h_hasher.update(message);
    let h = Scalar::from_hash(h_hasher);

    let r_check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&h, &(-ed_pub), &s);
    r_check.compress().to_bytes() == r_bytes
}

impl SessionRecord {
    pub fn init_outbound(
        local_identity: KeyPair,
        local_reg_id: u32,
        bundle: &PreKeyBundle,
    ) -> Self {
        let base_key = KeyPair::generate();

        let dh1 = local_identity.dh(&bundle.signed_pre_key_public);
        let dh2 = base_key.dh(&bundle.identity_key);
        let dh3 = base_key.dh(&bundle.signed_pre_key_public);

        let mut master_secret = Vec::with_capacity(160);
        master_secret.extend_from_slice(&[0xFFu8; 32]);
        master_secret.extend_from_slice(&dh1);
        master_secret.extend_from_slice(&dh2);
        master_secret.extend_from_slice(&dh3);

        if let Some(opk) = &bundle.pre_key_public {
            let dh4 = base_key.dh(opk);
            master_secret.extend_from_slice(&dh4);
        }

        let hk = Hkdf::<Sha256>::new(None, &master_secret);
        let mut derived = [0u8; 64];
        hk.expand(WHISPER_INFO, &mut derived).unwrap();

        let mut initial_rk = [0u8; 32];
        initial_rk.copy_from_slice(&derived[..32]);

        let local_ratchet = KeyPair::generate();
        let dh_ratchet = local_ratchet.dh(&bundle.signed_pre_key_public);
        let (root_key, send_ck) = kdf_rk(&initial_rk, &dh_ratchet);

        Self {
            root_key,
            local_identity,
            remote_identity: bundle.identity_key,
            local_ratchet,
            remote_ratchet: Some(bundle.signed_pre_key_public),
            send_chain: Some(ChainState {
                chain_key: send_ck,
                index: 0,
                message_keys: HashMap::new(),
            }),
            recv_chains: HashMap::new(),
            previous_counter: 0,
            pending_pre_key: Some((
                bundle.pre_key_id.unwrap_or(0),
                bundle.signed_pre_key_id,
                base_key.public,
                local_reg_id,
            )),
        }
    }

    pub fn init_inbound(
        local_identity: KeyPair,
        signed_pre_key: &KeyPair,
        one_time_pre_key: Option<&KeyPair>,
        remote_identity: [u8; 32],
        remote_base_key: [u8; 32],
    ) -> Self {
        let dh1 = signed_pre_key.dh(&remote_identity);
        let dh2 = local_identity.dh(&remote_base_key);
        let dh3 = signed_pre_key.dh(&remote_base_key);

        let mut master_secret = Vec::with_capacity(160);
        master_secret.extend_from_slice(&[0xFFu8; 32]);
        master_secret.extend_from_slice(&dh1);
        master_secret.extend_from_slice(&dh2);
        master_secret.extend_from_slice(&dh3);

        if let Some(opk) = one_time_pre_key {
            let dh4 = opk.dh(&remote_base_key);
            master_secret.extend_from_slice(&dh4);
        }

        let hk = Hkdf::<Sha256>::new(None, &master_secret);
        let mut derived = [0u8; 64];
        hk.expand(WHISPER_INFO, &mut derived).unwrap();

        let mut root_key = [0u8; 32];
        root_key.copy_from_slice(&derived[..32]);

        Self {
            root_key,
            local_identity,
            remote_identity,
            local_ratchet: signed_pre_key.clone(),
            remote_ratchet: None,
            send_chain: None,
            recv_chains: HashMap::new(),
            previous_counter: 0,
            pending_pre_key: None,
        }
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<(String, Vec<u8>), String> {
        if self.send_chain.is_none() {
            let remote_r = self.remote_ratchet.ok_or("Sin ratchet remoto")?;
            self.local_ratchet = KeyPair::generate();
            let dh_out = self.local_ratchet.dh(&remote_r);
            let (new_rk, new_ck) = kdf_rk(&self.root_key, &dh_out);
            self.root_key = new_rk;
            self.send_chain = Some(ChainState {
                chain_key: new_ck,
                index: 0,
                message_keys: HashMap::new(),
            });
        }

        let chain = self.send_chain.as_mut().unwrap();
        let (next_ck, msg_keys) = kdf_ck(&chain.chain_key);
        chain.chain_key = next_ck;
        let counter = chain.index;
        chain.index += 1;

        let cipher_key = &msg_keys[0..32];
        let mut mac_key = [0u8; 32];
        mac_key.copy_from_slice(&msg_keys[32..64]);
        let iv = &msg_keys[64..80];

        let ciphertext = aes256_cbc_encrypt_pkcs7(cipher_key, iv, plaintext)?;

        let mut ratchet_with_prefix = Vec::with_capacity(33);
        ratchet_with_prefix.push(0x05);
        ratchet_with_prefix.extend_from_slice(&self.local_ratchet.public);

        let proto = SignalMessageProto {
            ratchet_key: ratchet_with_prefix,
            counter,
            previous_counter: self.previous_counter,
            ciphertext,
        };

        let proto_bytes = proto.encode_to_vec();
        let mut serialized = Vec::with_capacity(1 + proto_bytes.len() + 8);
        serialized.push(SIGNAL_VERSION);
        serialized.extend_from_slice(&proto_bytes);

        let mac_tag = compute_mac(
            &mac_key,
            &self.local_identity.public,
            &self.remote_identity,
            &serialized,
        );
        serialized.extend_from_slice(&mac_tag);

        if let Some((pre_key_id, signed_pre_key_id, base_key, reg_id)) = self.pending_pre_key {
            let mut base_prefixed = Vec::with_capacity(33);
            base_prefixed.push(0x05);
            base_prefixed.extend_from_slice(&base_key);

            let mut id_prefixed = Vec::with_capacity(33);
            id_prefixed.push(0x05);
            id_prefixed.extend_from_slice(&self.local_identity.public);

            let pk_proto = PreKeySignalMessageProto {
                registration_id: reg_id,
                pre_key_id,
                signed_pre_key_id,
                base_key: base_prefixed,
                identity_key: id_prefixed,
                message: serialized,
            };

            let pk_bytes = pk_proto.encode_to_vec();
            let mut out = Vec::with_capacity(1 + pk_bytes.len());
            out.push(SIGNAL_VERSION);
            out.extend_from_slice(&pk_bytes);
            Ok(("pkmsg".to_string(), out))
        } else {
            Ok(("msg".to_string(), serialized))
        }
    }

    pub fn decrypt_msg(&mut self, raw: &[u8]) -> Result<Vec<u8>, String> {
        if raw.len() < 10 || raw[0] != SIGNAL_VERSION {
            return Err("Versión Signal inválida".into());
        }

        let (body, mac_tag) = raw.split_at(raw.len() - 8);
        let proto = SignalMessageProto::decode(&body[1..]).map_err(|e| e.to_string())?;

        let their_ratchet = Self::strip_dj_prefix(&proto.ratchet_key)?;

        if !self.recv_chains.contains_key(&their_ratchet) {
            if let Some(sc) = &self.send_chain {
                self.previous_counter = sc.index;
            }
            self.remote_ratchet = Some(their_ratchet);
            let dh_recv = self.local_ratchet.dh(&their_ratchet);
            let (rk1, ck_recv) = kdf_rk(&self.root_key, &dh_recv);

            self.local_ratchet = KeyPair::generate();
            let dh_send = self.local_ratchet.dh(&their_ratchet);
            let (rk2, ck_send) = kdf_rk(&rk1, &dh_send);

            self.root_key = rk2;
            self.send_chain = Some(ChainState {
                chain_key: ck_send,
                index: 0,
                message_keys: HashMap::new(),
            });
            self.recv_chains.insert(
                their_ratchet,
                ChainState {
                    chain_key: ck_recv,
                    index: 0,
                    message_keys: HashMap::new(),
                },
            );
        }

        let chain = self.recv_chains.get_mut(&their_ratchet).unwrap();
        let msg_keys: [u8; 80] = if let Some(mk) = chain.message_keys.remove(&proto.counter) {
            mk.as_slice()
                .try_into()
                .map_err(|_| "Clave de mensaje inválida")?
        } else {
            if proto.counter < chain.index {
                return Err("Mensaje duplicado".into());
            }
            if proto.counter - chain.index > 2000 {
                return Err("Salto excesivo".into());
            }
            while chain.index < proto.counter {
                let (next_ck, skipped_mk) = kdf_ck(&chain.chain_key);
                chain.chain_key = next_ck;
                chain.message_keys.insert(chain.index, skipped_mk.to_vec());
                chain.index += 1;
            }
            let (next_ck, current_mk) = kdf_ck(&chain.chain_key);
            chain.chain_key = next_ck;
            chain.index += 1;
            current_mk
        };

        let cipher_key = &msg_keys[0..32];
        let mut mac_key = [0u8; 32];
        mac_key.copy_from_slice(&msg_keys[32..64]);
        let iv = &msg_keys[64..80];

        let expected_mac = compute_mac(
            &mac_key,
            &self.remote_identity,
            &self.local_identity.public,
            body,
        );
        if expected_mac != mac_tag {
            return Err("MAC Signal inválido".into());
        }

        self.pending_pre_key = None;

        aes256_cbc_decrypt_pkcs7(cipher_key, iv, &proto.ciphertext, "Error AES-CBC")
    }

    pub fn strip_dj_prefix(key: &[u8]) -> Result<[u8; 32], String> {
        let mut out = [0u8; 32];
        if key.len() == 33 && key[0] == 0x05 {
            out.copy_from_slice(&key[1..]);
            Ok(out)
        } else if key.len() == 32 {
            out.copy_from_slice(key);
            Ok(out)
        } else {
            Err("Longitud de llave inválida".into())
        }
    }
}

impl SenderKeyRecord {
    pub fn generate() -> Self {
        let mut rng = rand::thread_rng();
        let key_id = rng.next_u32() & 0x7FFFFFFF;
        let mut chain_key = [0u8; 32];
        rng.fill_bytes(&mut chain_key);
        let signing = KeyPair::generate();

        Self {
            key_id,
            iteration: 0,
            chain_key,
            signing_private: Some(signing.private),
            signing_public: signing.public,
            message_keys: HashMap::new(),
        }
    }

    pub fn from_distribution(raw: &[u8]) -> Result<Self, String> {
        if raw.is_empty() || raw[0] != SIGNAL_VERSION {
            return Err("Versión SenderKeyDistribution inválida".into());
        }
        let proto =
            SenderKeyDistributionMessageProto::decode(&raw[1..]).map_err(|e| e.to_string())?;

        let mut chain_key = [0u8; 32];
        if proto.chain_key.len() != 32 {
            return Err("ChainKey inválida".into());
        }
        chain_key.copy_from_slice(&proto.chain_key);
        let signing_public = SessionRecord::strip_dj_prefix(&proto.signing_key)?;

        Ok(Self {
            key_id: proto.id,
            iteration: proto.iteration,
            chain_key,
            signing_private: None,
            signing_public,
            message_keys: HashMap::new(),
        })
    }

    pub fn to_distribution_bytes(&self) -> Vec<u8> {
        let mut pub_prefixed = Vec::with_capacity(33);
        pub_prefixed.push(0x05);
        pub_prefixed.extend_from_slice(&self.signing_public);

        let proto = SenderKeyDistributionMessageProto {
            id: self.key_id,
            iteration: self.iteration,
            chain_key: self.chain_key.to_vec(),
            signing_key: pub_prefixed,
        };

        let encoded = proto.encode_to_vec();
        let mut out = Vec::with_capacity(1 + encoded.len());
        out.push(SIGNAL_VERSION);
        out.extend_from_slice(&encoded);
        out
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let sign_priv = self
            .signing_private
            .ok_or("Sin llave privada de firma")?;

        let (next_ck, derived) = kdf_sender_key(&self.chain_key);
        self.chain_key = next_ck;
        let current_iter = self.iteration;
        self.iteration += 1;

        let iv = &derived[0..16];
        let cipher_key = &derived[16..48];

        let ciphertext = aes256_cbc_encrypt_pkcs7(cipher_key, iv, plaintext)?;

        let proto = SenderKeyMessageProto {
            id: self.key_id,
            iteration: current_iter,
            ciphertext,
        };

        let proto_bytes = proto.encode_to_vec();
        let mut body = Vec::with_capacity(1 + proto_bytes.len());
        body.push(SIGNAL_VERSION);
        body.extend_from_slice(&proto_bytes);

        let sig = sign_xeddsa(&sign_priv, &body);
        let mut out = Vec::with_capacity(body.len() + 64);
        out.extend_from_slice(&body);
        out.extend_from_slice(&sig);

        Ok(out)
    }

    pub fn decrypt(&mut self, raw: &[u8]) -> Result<Vec<u8>, String> {
        if raw.len() < 66 || raw[0] != SIGNAL_VERSION {
            return Err("SenderKeyMessage inválido".into());
        }

        let (body, sig) = raw.split_at(raw.len() - 64);
        if !verify_xeddsa(&self.signing_public, body, sig) {
            return Err("Firma XEdDSA inválida".into());
        }

        let proto = SenderKeyMessageProto::decode(&body[1..]).map_err(|e| e.to_string())?;
        if proto.id != self.key_id {
            return Err("SenderKey ID no coincide".into());
        }

        let derived: [u8; 48] = if let Some(d) = self.message_keys.remove(&proto.iteration) {
            d.as_slice()
                .try_into()
                .map_err(|_| "Clave de grupo inválida")?
        } else {
            if proto.iteration < self.iteration {
                return Err("Mensaje de grupo antiguo".into());
            }
            if proto.iteration - self.iteration > 2000 {
                return Err("Salto de iteración excesivo".into());
            }
            while self.iteration < proto.iteration {
                let (next_ck, skipped) = kdf_sender_key(&self.chain_key);
                self.chain_key = next_ck;
                self.message_keys.insert(self.iteration, skipped.to_vec());
                self.iteration += 1;
            }
            let (next_ck, current) = kdf_sender_key(&self.chain_key);
            self.chain_key = next_ck;
            self.iteration += 1;
            current
        };

        let iv = &derived[0..16];
        let cipher_key = &derived[16..48];

        aes256_cbc_decrypt_pkcs7(cipher_key, iv, &proto.ciphertext, "Error descifrando grupo")
    }
}

pub struct SignalProtocolStore {
    pub identity: KeyPair,
    pub registration_id: u32,
    pub signed_pre_key: KeyPair,
    pub signed_pre_key_id: u32,
    pub one_time_pre_keys: HashMap<u32, KeyPair>,
    pub sessions: HashMap<String, SessionRecord>,
    pub sender_keys: HashMap<String, SenderKeyRecord>,
}

impl SignalProtocolStore {
    pub fn encrypt_for_jid(
        &mut self,
        jid: &str,
        plaintext: &[u8],
    ) -> Result<(String, Vec<u8>), String> {
        let session = self
            .sessions
            .get_mut(jid)
            .ok_or_else(|| format!("Sin sesión para {}", jid))?;
        session.encrypt(plaintext)
    }

    pub fn decrypt_from_jid(
        &mut self,
        jid: &str,
        enc_type: &str,
        ciphertext: &[u8],
    ) -> Result<(Vec<u8>, Option<u32>), String> {
        if enc_type == "pkmsg" {
            if ciphertext.is_empty() || ciphertext[0] != SIGNAL_VERSION {
                return Err("PreKeySignalMessage inválido".into());
            }
            let pk_proto = PreKeySignalMessageProto::decode(&ciphertext[1..])
                .map_err(|e| e.to_string())?;

            let remote_id = SessionRecord::strip_dj_prefix(&pk_proto.identity_key)?;
            let remote_base = SessionRecord::strip_dj_prefix(&pk_proto.base_key)?;
            let consumed_id = pk_proto.pre_key_id;
            let opk = self.one_time_pre_keys.remove(&consumed_id);

            let mut session = SessionRecord::init_inbound(
                self.identity.clone(),
                &self.signed_pre_key,
                opk.as_ref(),
                remote_id,
                remote_base,
            );
            let plain = session.decrypt_msg(&pk_proto.message)?;
            self.sessions.insert(jid.to_string(), session);
            Ok((plain, Some(consumed_id)))
        } else {
            let session = self
                .sessions
                .get_mut(jid)
                .ok_or_else(|| format!("Sin sesión activa para {}", jid))?;
            let plain = session.decrypt_msg(ciphertext)?;
            Ok((plain, None))
        }
    }

    pub fn encrypt_group_message(
        &mut self,
        group_jid: &str,
        sender_jid: &str,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Option<Vec<u8>>), String> {
        let key = format!("{}::{}", group_jid, sender_jid);
        let is_new = !self.sender_keys.contains_key(&key);
        let record = self
            .sender_keys
            .entry(key)
            .or_insert_with(SenderKeyRecord::generate);

        let skmsg = record.encrypt(plaintext)?;
        let dist = if is_new {
            Some(record.to_distribution_bytes())
        } else {
            None
        };
        Ok((skmsg, dist))
    }

    pub fn process_sender_key_distribution(
        &mut self,
        group_jid: &str,
        sender_jid: &str,
        dist_bytes: &[u8],
    ) -> Result<(), String> {
        let key = format!("{}::{}", group_jid, sender_jid);
        let record = SenderKeyRecord::from_distribution(dist_bytes)?;
        self.sender_keys.insert(key, record);
        Ok(())
    }

    pub fn decrypt_group_message(
        &mut self,
        group_jid: &str,
        sender_jid: &str,
        skmsg_bytes: &[u8],
    ) -> Result<Vec<u8>, String> {
        let key = format!("{}::{}", group_jid, sender_jid);
        let record = self
            .sender_keys
            .get_mut(&key)
            .ok_or_else(|| format!("Sin SenderKey para {} en {}", sender_jid, group_jid))?;
        record.decrypt(skmsg_bytes)
    }
}

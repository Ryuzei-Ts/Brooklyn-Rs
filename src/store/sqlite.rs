use rand::RngCore;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

use crate::crypto::signal::{KeyPair, SenderKeyRecord, SessionRecord, SignalProtocolStore};

pub struct SessionStore {
    conn: Mutex<Connection>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AuthCredentials {
    pub noise_private: Vec<u8>,
    pub noise_public: Vec<u8>,
    pub identity_private: Vec<u8>,
    pub identity_public: Vec<u8>,
    pub signed_pre_key_private: Vec<u8>,
    pub signed_pre_key_public: Vec<u8>,
    pub signed_pre_key_id: u32,
    pub adv_secret_key: Vec<u8>,
    pub registration_id: u32,
    pub me_jid: Option<String>,
    pub account_details: Option<Vec<u8>>,
    pub account_signature: Option<Vec<u8>>,
    pub account_signature_key: Option<Vec<u8>>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredPollInfo {
    pub creator_jid: String,
    pub secret: Vec<u8>,
    pub options: Vec<String>,
}

impl SessionStore {
    pub fn new(db_path: &str) -> Result<Self, String> {
        let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA cache_size = -64000;
             PRAGMA temp_store = MEMORY;
             CREATE TABLE IF NOT EXISTS credentials (
                 id INTEGER PRIMARY KEY,
                 data BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS sessions (
                 jid TEXT PRIMARY KEY,
                 data BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS pre_keys (
                 id INTEGER PRIMARY KEY,
                 data BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS sender_keys (
                 key_id TEXT PRIMARY KEY,
                 data BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS poll_secrets (
                 msg_id TEXT PRIMARY KEY,
                 data BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS app_state_keys (
                 key_id BLOB PRIMARY KEY,
                 key_data BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS app_state_versions (
                 collection TEXT PRIMARY KEY,
                 version INTEGER NOT NULL,
                 lt_hash BLOB NOT NULL
             );",
        )
        .map_err(|e| e.to_string())?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn load_or_create_creds(&self) -> Result<AuthCredentials, String> {
        let conn = self.conn.lock().unwrap();
        let existing: rusqlite::Result<Vec<u8>> = conn.query_row(
            "SELECT data FROM credentials WHERE id = 1",
            [],
            |row| row.get(0),
        );

        if let Ok(blob) = existing {
            if let Ok(creds) = serde_json::from_slice::<AuthCredentials>(&blob) {
                return Ok(creds);
            }
        }

        let noise_kp = KeyPair::generate();
        let id_kp = KeyPair::generate();
        let spk_kp = KeyPair::generate();
        let mut adv_secret = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut adv_secret);
        let reg_id = (rand::thread_rng().next_u32() & 0x3FFF) + 1;

        let creds = AuthCredentials {
            noise_private: noise_kp.private.to_vec(),
            noise_public: noise_kp.public.to_vec(),
            identity_private: id_kp.private.to_vec(),
            identity_public: id_kp.public.to_vec(),
            signed_pre_key_private: spk_kp.private.to_vec(),
            signed_pre_key_public: spk_kp.public.to_vec(),
            signed_pre_key_id: 1,
            adv_secret_key: adv_secret,
            registration_id: reg_id,
            me_jid: None,
            account_details: None,
            account_signature: None,
            account_signature_key: None,
        };

        let serialized = serde_json::to_vec(&creds).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO credentials (id, data) VALUES (1, ?1)",
            params![serialized],
        )
        .map_err(|e| e.to_string())?;

        Ok(creds)
    }

    pub fn save_creds(&self, creds: &AuthCredentials) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let serialized = serde_json::to_vec(creds).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO credentials (id, data) VALUES (1, ?1)",
            params![serialized],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn load_signal_store(&self, creds: &AuthCredentials) -> Result<SignalProtocolStore, String> {
        let conn = self.conn.lock().unwrap();

        let mut id_priv = [0u8; 32];
        let mut id_pub = [0u8; 32];
        id_priv.copy_from_slice(&creds.identity_private);
        id_pub.copy_from_slice(&creds.identity_public);

        let mut spk_priv = [0u8; 32];
        let mut spk_pub = [0u8; 32];
        spk_priv.copy_from_slice(&creds.signed_pre_key_private);
        spk_pub.copy_from_slice(&creds.signed_pre_key_public);

        let mut one_time_pre_keys = HashMap::new();
        {
            let mut stmt = conn
                .prepare("SELECT id, data FROM pre_keys")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| {
                    let id: u32 = row.get(0)?;
                    let blob: Vec<u8> = row.get(1)?;
                    Ok((id, blob))
                })
                .map_err(|e| e.to_string())?;

            for row in rows.flatten() {
                if let Ok(kp) = serde_json::from_slice::<KeyPair>(&row.1) {
                    one_time_pre_keys.insert(row.0, kp);
                }
            }
        }

        if one_time_pre_keys.is_empty() {
            let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
            for id in 1..=100u32 {
                let kp = KeyPair::generate();
                let blob = serde_json::to_vec(&kp).map_err(|e| e.to_string())?;
                tx.execute(
                    "INSERT INTO pre_keys (id, data) VALUES (?1, ?2)",
                    params![id, blob],
                )
                .map_err(|e| e.to_string())?;
                one_time_pre_keys.insert(id, kp);
            }
            tx.commit().map_err(|e| e.to_string())?;
        }

        let mut sessions = HashMap::new();
        {
            let mut stmt = conn
                .prepare("SELECT jid, data FROM sessions")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| {
                    let jid: String = row.get(0)?;
                    let blob: Vec<u8> = row.get(1)?;
                    Ok((jid, blob))
                })
                .map_err(|e| e.to_string())?;

            for row in rows.flatten() {
                if let Ok(rec) = serde_json::from_slice::<SessionRecord>(&row.1) {
                    sessions.insert(row.0, rec);
                }
            }
        }

        let mut sender_keys = HashMap::new();
        {
            let mut stmt = conn
                .prepare("SELECT key_id, data FROM sender_keys")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| {
                    let kid: String = row.get(0)?;
                    let blob: Vec<u8> = row.get(1)?;
                    Ok((kid, blob))
                })
                .map_err(|e| e.to_string())?;

            for row in rows.flatten() {
                if let Ok(rec) = serde_json::from_slice::<SenderKeyRecord>(&row.1) {
                    sender_keys.insert(row.0, rec);
                }
            }
        }

        Ok(SignalProtocolStore {
            identity: KeyPair {
                private: id_priv,
                public: id_pub,
            },
            registration_id: creds.registration_id,
            signed_pre_key: KeyPair {
                private: spk_priv,
                public: spk_pub,
            },
            signed_pre_key_id: creds.signed_pre_key_id,
            one_time_pre_keys,
            sessions,
            sender_keys,
        })
    }

    pub fn save_session(&self, jid: &str, session: &SessionRecord) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let blob = serde_json::to_vec(session).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO sessions (jid, data) VALUES (?1, ?2)",
            params![jid, blob],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_session(&self, jid: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM sessions WHERE jid = ?1", params![jid])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn save_sender_key(&self, key: &str, record: &SenderKeyRecord) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let blob = serde_json::to_vec(record).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO sender_keys (key_id, data) VALUES (?1, ?2)",
            params![key, blob],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn save_pre_key(&self, id: u32, kp: &KeyPair) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let blob = serde_json::to_vec(kp).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO pre_keys (id, data) VALUES (?1, ?2)",
            params![id, blob],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_pre_key(&self, id: u32) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM pre_keys WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn save_poll_info(&self, msg_id: &str, info: &StoredPollInfo) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let blob = serde_json::to_vec(info).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO poll_secrets (msg_id, data) VALUES (?1, ?2)",
            params![msg_id, blob],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_poll_info(&self, msg_id: &str) -> Option<StoredPollInfo> {
        let conn = self.conn.lock().unwrap();
        let blob: Vec<u8> = conn
            .query_row(
                "SELECT data FROM poll_secrets WHERE msg_id = ?1",
                params![msg_id],
                |row| row.get(0),
            )
            .ok()?;
        serde_json::from_slice(&blob).ok()
    }

    pub fn save_app_state_key(&self, key_id: &[u8], key_data: &[u8]) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO app_state_keys (key_id, key_data) VALUES (?1, ?2)",
            params![key_id, key_data],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_app_state_key(&self, key_id: &[u8]) -> Option<Vec<u8>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT key_data FROM app_state_keys WHERE key_id = ?1",
            params![key_id],
            |row| row.get(0),
        )
        .ok()
    }

    pub fn get_app_state_version(&self, collection: &str) -> (u64, [u8; 128]) {
        let conn = self.conn.lock().unwrap();
        let res: rusqlite::Result<(u64, Vec<u8>)> = conn.query_row(
            "SELECT version, lt_hash FROM app_state_versions WHERE collection = ?1",
            params![collection],
            |row| Ok((row.get(0)?, row.get(1)?)),
        );
        if let Ok((ver, hash_vec)) = res {
            if hash_vec.len() == 128 {
                let mut arr = [0u8; 128];
                arr.copy_from_slice(&hash_vec);
                return (ver, arr);
            }
        }
        (0, [0u8; 128])
    }

    pub fn save_app_state_version(
        &self,
        collection: &str,
        version: u64,
        lt_hash: &[u8; 128],
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO app_state_versions (collection, version, lt_hash) VALUES (?1, ?2, ?3)",
            params![collection, version, &lt_hash[..]],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }
}

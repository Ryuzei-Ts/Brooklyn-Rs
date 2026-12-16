use rand::RngCore;
use rusqlite::{params, Connection};
use std::sync::Mutex;

pub struct SessionStore {
    conn: Mutex<Connection>,
}

#[derive(Clone)]
pub struct AuthCredentials {
    pub noise_private: Vec<u8>,
    pub noise_public: Vec<u8>,
    pub identity_private: Vec<u8>,
    pub identity_public: Vec<u8>,
    pub adv_secret_key: Vec<u8>,
    pub registration_id: u32,
}

impl SessionStore {
    pub fn new(db_path: &str) -> Result<Self, String> {
        let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY,
                noise_priv BLOB,
                noise_pub BLOB,
                id_priv BLOB,
                id_pub BLOB,
                adv_secret BLOB,
                reg_id INTEGER
            )",
            [],
        )
        .map_err(|e| e.to_string())?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn load_or_create_creds(&self) -> Result<AuthCredentials, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT noise_priv, noise_pub, id_priv, id_pub, adv_secret, reg_id FROM credentials WHERE id = 1")
            .map_err(|e| e.to_string())?;

        let existing = stmt.query_row([], |row| {
            Ok(AuthCredentials {
                noise_private: row.get(0)?,
                noise_public: row.get(1)?,
                identity_private: row.get(2)?,
                identity_public: row.get(3)?,
                adv_secret_key: row.get(4)?,
                registration_id: row.get(5)?,
            })
        });

        if let Ok(creds) = existing {
            return Ok(creds);
        }

        let mut rng = rand::thread_rng();
        let mut noise_priv = vec![0u8; 32];
        let mut noise_pub = vec![0u8; 32];
        let mut id_priv = vec![0u8; 32];
        let mut id_pub = vec![0u8; 32];
        let mut adv_secret = vec![0u8; 32];

        rng.fill_bytes(&mut noise_priv);
        rng.fill_bytes(&mut noise_pub);
        rng.fill_bytes(&mut id_priv);
        rng.fill_bytes(&mut id_pub);
        rng.fill_bytes(&mut adv_secret);
        let reg_id = rng.next_u32() & 0x3FFF;

        conn.execute(
            "INSERT INTO credentials (id, noise_priv, noise_pub, id_priv, id_pub, adv_secret, reg_id) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)",
            params![noise_priv, noise_pub, id_priv, id_pub, adv_secret, reg_id],
        )
        .map_err(|e| e.to_string())?;

        Ok(AuthCredentials {
            noise_private: noise_priv,
            noise_public: noise_pub,
            identity_private: id_priv,
            identity_public: id_pub,
            adv_secret_key: adv_secret,
            registration_id: reg_id,
        })
    }
}

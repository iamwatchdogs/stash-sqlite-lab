use crate::{Result, search::score};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{AeadInPlace, OsRng, rand_core::RngCore},
};
use rusqlite::{Connection, params};
use zeroize::Zeroizing;

pub const MARKER: &str = "quartzunsearchablevalue";
pub const LABEL: &str = "cobaltprivatefield";
const PIN_DIGITS: usize = 4;
const MEMORY_KIB: u32 = 19 * 1024;
const ITERATIONS: u32 = 2;
const LANES: u32 = 1;
const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const WRAP_CONTEXT: &[u8] = b"lab/v1/vault-key";
const FIXTURE_ORIGIN: i64 = 1_700_000_000;
type Key = Zeroizing<[u8; KEY_BYTES]>;

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    OsRng
        .try_fill_bytes(&mut bytes[..])
        .map_err(|_| "random generator failed")?;
    Ok(bytes)
}

fn derive(pin: &str, salt: &[u8]) -> Result<Key> {
    if pin.len() != PIN_DIGITS || !pin.bytes().all(|b| b.is_ascii_digit()) || salt.len() != 16 {
        return Err("invalid credential".into());
    }
    let params = Params::new(MEMORY_KIB, ITERATIONS, LANES, Some(KEY_BYTES))
        .map_err(|_| "invalid parameters")?;
    let mut key = Zeroizing::new([0; KEY_BYTES]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pin.as_bytes(), salt, &mut key[..])
        .map_err(|_| "key derivation failed")?;
    Ok(key)
}

fn seal(key: &Key, context: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce = random::<NONCE_BYTES>()?;
    let mut blob = Vec::with_capacity(NONCE_BYTES + plaintext.len() + TAG_BYTES);
    blob.extend_from_slice(&nonce[..]);
    let mut data = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG_BYTES));
    data.extend_from_slice(plaintext);
    XChaCha20Poly1305::new((&**key).into())
        .encrypt_in_place(XNonce::from_slice(&nonce[..]), context, &mut *data)
        .map_err(|_| "encryption failed")?;
    blob.extend_from_slice(&data);
    Ok(blob)
}

fn open(key: &Key, context: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (nonce, body) = blob
        .split_at_checked(NONCE_BYTES)
        .ok_or("invalid ciphertext")?;
    let mut data = Zeroizing::new(body.to_vec());
    XChaCha20Poly1305::new((&**key).into())
        .decrypt_in_place(XNonce::from_slice(nonce), context, &mut *data)
        .map_err(|_| "authentication failed")?;
    Ok(data)
}

#[derive(Default)]
pub struct Vault {
    key: Option<Key>,
    epoch: u64,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl Vault {
    pub fn setup(&mut self, c: &Connection, pin: &str) -> Result<()> {
        if !c.is_autocommit() {
            return Err("setup requires committed storage".into());
        }
        let salt = random::<16>()?;
        let key = random::<KEY_BYTES>()?;
        let wrapped = seal(&derive(pin, &salt[..])?, WRAP_CONTEXT, &key[..])?;
        c.execute(
            "INSERT INTO vault VALUES(1,?,?,?,?,?)",
            params![&salt[..], MEMORY_KIB, ITERATIONS, LANES, wrapped],
        )?;
        self.lock();
        self.key = Some(key);
        Ok(())
    }

    pub fn unlock(&mut self, c: &Connection, pin: &str) -> Result<()> {
        self.lock();
        // Reject unknown KDF settings before allocating memory from an untrusted snapshot.
        let (salt,wrapped):(Vec<u8>,Vec<u8>)=c.query_row("SELECT salt,wrapped FROM vault WHERE singleton=1 AND memory_kib=? AND iterations=? AND lanes=?",
            params![MEMORY_KIB,ITERATIONS,LANES],|row|Ok((row.get(0)?,row.get(1)?)))?;
        let raw = open(&derive(pin, &salt)?, WRAP_CONTEXT, &wrapped)?;
        let mut key = Zeroizing::new([0; KEY_BYTES]);
        key.copy_from_slice(
            raw.as_slice()
                .first_chunk::<KEY_BYTES>()
                .ok_or("invalid key")?,
        );
        self.key = Some(key);
        Ok(())
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn accepts(&self, epoch: u64) -> bool {
        self.epoch == epoch && self.key.is_some()
    }
    pub fn lock(&mut self) {
        self.key = None;
        self.epoch = self.epoch.wrapping_add(1);
    }

    pub fn insert(&mut self, c: &Connection, id: i64) -> Result<()> {
        let key = self.key.as_ref().ok_or("locked")?;
        let created = FIXTURE_ORIGIN.checked_add(id).ok_or("invalid id")?;
        let data = Zeroizing::new(format!("credential {id}\n{LABEL}\n{MARKER}"));
        let blob = seal(key, &id.to_le_bytes(), data.as_bytes())?;
        c.execute(
            "INSERT INTO secrets(id,created,payload) VALUES(?,?,?)",
            params![id, created, blob],
        )?;
        Ok(())
    }

    pub fn find(&self, c: &Connection, q: &str) -> Result<Vec<i64>> {
        let Some(key) = &self.key else {
            return Ok(Vec::new());
        };
        let mut stmt =
            c.prepare("SELECT id,payload FROM secrets WHERE deleted IS NULL ORDER BY id")?;
        let mut rows = stmt.query([])?;
        let mut hits = Vec::new();
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let data = open(key, &id.to_le_bytes(), row.get_ref(1)?.as_blob()?)?;
            let mut fields = std::str::from_utf8(&data)?.split('\n');
            let title = fields.next().ok_or("invalid payload")?;
            let label = fields.next().ok_or("invalid payload")?;
            if let Some(rank) = score(title, label, q) {
                hits.push((std::cmp::Reverse(rank), id));
            }
        }
        hits.sort_unstable();
        Ok(hits.into_iter().map(|(_, id)| id).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_revokes_results_and_values_never_match() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(include_str!("../sql/vault.sql"))?;
        let mut vault = Vault::default();
        let pin = "0042";
        assert!(vault.setup(&db, "42").is_err());
        vault.setup(&db, pin)?;
        vault.insert(&db, 1)?;
        let epoch = vault.epoch();
        assert_eq!(vault.find(&db, LABEL)?, [1]);
        assert!(vault.find(&db, MARKER)?.is_empty());
        vault.lock();
        assert!(vault.find(&db, LABEL)?.is_empty());
        assert!(vault.unlock(&db, "0043").is_err());
        vault.unlock(&db, pin)?;
        assert!(!vault.accepts(epoch));
        assert_eq!(vault.find(&db, LABEL)?, [1]);
        db.execute("UPDATE secrets SET id=2", [])?;
        assert!(vault.find(&db, LABEL).is_err());
        Ok(())
    }
}

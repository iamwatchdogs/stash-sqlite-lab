use crate::{Result, search::score};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{AeadInPlace, OsRng, rand_core::RngCore},
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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
const PAYLOAD_V2: u8 = 0x01;
type Key = Zeroizing<[u8; KEY_BYTES]>;

/// Policy controlling whether a secret's private notes participate in metadata search.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteSearchPolicy {
    #[default]
    Exclude,
    Include,
}

impl Zeroize for NoteSearchPolicy {
    fn zeroize(&mut self) {
        *self = Self::Exclude;
    }
}

/// Policy controlling whether expired secrets are included in search results.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExpiryPolicy {
    #[default]
    ActiveOnly,
    IncludeExpired,
}

/// Synthetic encrypted secret payload stored inside `secrets.payload`.
///
/// The SQLite schema (`sql/vault.sql`) stays unchanged and compatible with baseline fixtures:
/// - Legacy payloads (written by [`Vault::insert`]) use 3 newline-delimited lines:
///   `title\nlabel\nvalue`.
/// - Versioned metadata payloads (written by [`Vault::insert_record`]) prefix UTF-8 JSON with
///   a single `0x01` byte inside the same XChaCha20-Poly1305 ciphertext bound to `id.to_le_bytes()`.
///
/// `value` is always excluded from search scoring. `private_notes` is excluded unless
/// `note_search_policy` is [`NoteSearchPolicy::Include`].
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SecretRecord {
    pub title: String,
    pub tags: Vec<String>,
    pub label: String,
    pub description: String,
    pub private_notes: Option<String>,
    #[serde(default)]
    pub note_search_policy: NoteSearchPolicy,
    pub expires_at: Option<i64>,
    pub created: i64,
    pub updated: i64,
    pub usage: u64,
    pub pinned: bool,
    pub value: String,
}

impl Default for SecretRecord {
    fn default() -> Self {
        Self {
            title: String::new(),
            tags: Vec::new(),
            label: String::new(),
            description: String::new(),
            private_notes: None,
            note_search_policy: NoteSearchPolicy::Exclude,
            expires_at: None,
            created: FIXTURE_ORIGIN,
            updated: FIXTURE_ORIGIN,
            usage: 0,
            pinned: false,
            value: String::new(),
        }
    }
}

impl std::fmt::Debug for SecretRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretRecord")
            .field("title", &"[redacted]")
            .field("tags_len", &self.tags.len())
            .field("label", &"[redacted]")
            .field("description", &"[redacted]")
            .field("has_private_notes", &self.private_notes.is_some())
            .field("note_search_policy", &self.note_search_policy)
            .field("expires_at", &self.expires_at)
            .field("created", &self.created)
            .field("updated", &self.updated)
            .field("usage", &self.usage)
            .field("pinned", &self.pinned)
            .field("value", &"[redacted]")
            .finish()
    }
}

impl SecretRecord {
    fn validate(&self) -> Result<()> {
        if self.title.trim().is_empty() {
            return Err("title required".into());
        }
        if self.updated < self.created {
            return Err("updated precedes created".into());
        }
        if let Some(expiry) = self.expires_at
            && expiry < self.created
        {
            return Err("expiry precedes created".into());
        }
        Ok(())
    }
}

fn validate_pin(pin: &str) -> Result<()> {
    if pin.len() != PIN_DIGITS || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid credential".into());
    }
    Ok(())
}

fn ct_eq(a: &[u8; KEY_BYTES], b: &[u8; KEY_BYTES]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y))
        == 0
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    OsRng
        .try_fill_bytes(&mut bytes[..])
        .map_err(|_| "random generator failed")?;
    Ok(bytes)
}

fn derive(pin: &str, salt: &[u8]) -> Result<Key> {
    validate_pin(pin)?;
    if salt.len() != 16 {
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

fn seal_v2(key: &Key, id: i64, record: &SecretRecord) -> Result<Vec<u8>> {
    record.validate()?;
    let est = 1
        + 256
        + record.title.len()
        + record.label.len()
        + record.description.len()
        + record.value.len()
        + record.private_notes.as_deref().map_or(0, str::len)
        + record.tags.iter().map(|t| t.len() + 4).sum::<usize>();
    let mut plaintext = Zeroizing::new(Vec::with_capacity(est));
    plaintext.push(PAYLOAD_V2);
    serde_json::to_writer(&mut *plaintext, record).map_err(|_| "serialization failed")?;
    seal(key, &id.to_le_bytes(), &plaintext)
}

fn decode_v2(row_created: i64, json_bytes: &[u8]) -> Result<SecretRecord> {
    let record: SecretRecord = serde_json::from_slice(json_bytes).map_err(|_| "invalid payload")?;
    record.validate()?;
    if record.created != row_created {
        return Err("metadata mismatch".into());
    }
    Ok(record)
}

fn parse_legacy(data: &[u8]) -> Result<(&str, &str, &str)> {
    let mut fields = std::str::from_utf8(data)?.splitn(3, '\n');
    let title = fields.next().ok_or("invalid payload")?;
    let label = fields.next().ok_or("invalid payload")?;
    let value = fields.next().ok_or("invalid payload")?;
    Ok((title, label, value))
}

fn build_searchable(record: &SecretRecord) -> (Zeroizing<String>, Zeroizing<String>) {
    let primary_cap = record.title.len() + record.tags.iter().map(|t| t.len() + 1).sum::<usize>();
    let mut primary = Zeroizing::new(String::with_capacity(primary_cap));
    primary.push_str(&record.title);
    for tag in &record.tags {
        primary.push(' ');
        primary.push_str(tag);
    }

    let notes_len = match (record.note_search_policy, &record.private_notes) {
        (NoteSearchPolicy::Include, Some(notes)) => notes.len() + 1,
        _ => 0,
    };
    let secondary_cap = record.label.len() + record.description.len() + 1 + notes_len;
    let mut secondary = Zeroizing::new(String::with_capacity(secondary_cap));
    secondary.push_str(&record.label);
    if !record.description.is_empty() {
        secondary.push(' ');
        secondary.push_str(&record.description);
    }
    if record.note_search_policy == NoteSearchPolicy::Include
        && let Some(notes) = &record.private_notes
        && !notes.is_empty()
    {
        secondary.push(' ');
        secondary.push_str(notes);
    }

    (primary, secondary)
}

fn find_with_key(
    key: &Key,
    c: &Connection,
    q: &str,
    now: Option<i64>,
    expiry: ExpiryPolicy,
) -> Result<Vec<i64>> {
    let mut stmt =
        c.prepare("SELECT id,created,payload FROM secrets WHERE deleted IS NULL ORDER BY id")?;
    let mut rows = stmt.query([])?;
    let mut hits = Vec::new();
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let row_created: i64 = row.get(1)?;
        let data = open(key, &id.to_le_bytes(), row.get_ref(2)?.as_blob()?)?;
        if let Some((&PAYLOAD_V2, json_bytes)) = data.split_first() {
            let decoded = decode_v2(row_created, json_bytes)?;
            if expiry == ExpiryPolicy::ActiveOnly
                && let Some(current) = now
                && decoded.expires_at.is_some_and(|exp| exp <= current)
            {
                continue;
            }
            let (primary, secondary) = build_searchable(&decoded);
            if let Some(rank) = score(&primary, &secondary, q) {
                hits.push((
                    Reverse(rank),
                    Reverse(decoded.pinned),
                    Reverse(decoded.updated),
                    Reverse(decoded.usage),
                    id,
                ));
            }
        } else {
            let (title, label, _value) = parse_legacy(&data)?;
            if let Some(rank) = score(title, label, q) {
                hits.push((Reverse(rank), Reverse(false), Reverse(0), Reverse(0), id));
            }
        }
    }
    hits.sort_unstable();
    Ok(hits.into_iter().map(|(_, _, _, _, id)| id).collect())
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

    /// Transactionally rewrap the vault master key under `new_pin` with a fresh random salt.
    ///
    /// Requires the vault to be unlocked and `c` to be in autocommit mode so this call owns the
    /// write transaction boundary. On any failure the database row, in-memory key, and epoch
    /// remain unchanged. On success the vault stays unlocked with the same data key and advances
    /// its epoch so pre-change operations are rejected.
    pub fn change_pin(&mut self, c: &Connection, old_pin: &str, new_pin: &str) -> Result<()> {
        let active_key = self.key.as_ref().ok_or("locked")?;
        validate_pin(old_pin)?;
        validate_pin(new_pin)?;
        if !c.is_autocommit() {
            return Err("pin change requires committed storage".into());
        }
        c.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> Result<()> {
            let (old_salt, old_wrapped): (Vec<u8>, Vec<u8>) = c.query_row(
                "SELECT salt,wrapped FROM vault WHERE singleton=1 AND memory_kib=? AND iterations=? AND lanes=?",
                params![MEMORY_KIB, ITERATIONS, LANES],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let raw = open(&derive(old_pin, &old_salt)?, WRAP_CONTEXT, &old_wrapped)?;
            let mut unwrapped = Zeroizing::new([0; KEY_BYTES]);
            unwrapped.copy_from_slice(
                raw.as_slice()
                    .first_chunk::<KEY_BYTES>()
                    .ok_or("invalid key")?,
            );
            if !ct_eq(&unwrapped, active_key) {
                return Err("vault key mismatch".into());
            }
            let new_salt = random::<16>()?;
            let new_wrapped = seal(
                &derive(new_pin, &new_salt[..])?,
                WRAP_CONTEXT,
                &unwrapped[..],
            )?;
            let updated = c.execute(
                "UPDATE vault SET salt=?1, wrapped=?2
                 WHERE singleton=1 AND salt=?3 AND wrapped=?4
                   AND memory_kib=?5 AND iterations=?6 AND lanes=?7",
                params![
                    &new_salt[..],
                    new_wrapped,
                    old_salt,
                    old_wrapped,
                    MEMORY_KIB,
                    ITERATIONS,
                    LANES
                ],
            )?;
            if updated != 1 {
                return Err("vault row changed concurrently".into());
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                if let Err(err) = c.execute_batch("COMMIT") {
                    if !c.is_autocommit() {
                        let _ = c.execute_batch("ROLLBACK");
                    }
                    return Err(err.into());
                }
                self.epoch = self.epoch.wrapping_add(1);
                Ok(())
            }
            Err(err) => {
                if !c.is_autocommit() {
                    let _ = c.execute_batch("ROLLBACK");
                }
                Err(err)
            }
        }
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

    /// Insert a secret carrying full synthetic encrypted metadata using the unchanged schema.
    pub fn insert_record(&mut self, c: &Connection, id: i64, record: &SecretRecord) -> Result<()> {
        let key = self.key.as_ref().ok_or("locked")?;
        let blob = seal_v2(key, id, record)?;
        c.execute(
            "INSERT INTO secrets(id,created,payload) VALUES(?,?,?)",
            params![id, record.created, blob],
        )?;
        Ok(())
    }

    /// Decrypt and return a single non-deleted secret record (supports both baseline and v2 payloads).
    pub fn get_record(&self, c: &Connection, id: i64) -> Result<SecretRecord> {
        let key = self.key.as_ref().ok_or("locked")?;
        let (row_created, blob): (i64, Vec<u8>) = c.query_row(
            "SELECT created,payload FROM secrets WHERE id=?1 AND deleted IS NULL",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let data = open(key, &id.to_le_bytes(), &blob)?;
        if let Some((&PAYLOAD_V2, json_bytes)) = data.split_first() {
            decode_v2(row_created, json_bytes)
        } else {
            let (title, label, value) = parse_legacy(&data)?;
            Ok(SecretRecord {
                title: title.to_owned(),
                tags: Vec::new(),
                label: label.to_owned(),
                description: String::new(),
                private_notes: None,
                note_search_policy: NoteSearchPolicy::Exclude,
                expires_at: None,
                created: row_created,
                updated: row_created,
                usage: 0,
                pinned: false,
                value: value.to_owned(),
            })
        }
    }

    pub fn find(&self, c: &Connection, q: &str) -> Result<Vec<i64>> {
        let Some(key) = &self.key else {
            return Ok(Vec::new());
        };
        find_with_key(key, c, q, None, ExpiryPolicy::IncludeExpired)
    }

    /// Search encrypted metadata using `now` (integer seconds UTC) to apply `expiry` policy.
    pub fn find_at(
        &self,
        c: &Connection,
        q: &str,
        now: i64,
        expiry: ExpiryPolicy,
    ) -> Result<Vec<i64>> {
        let Some(key) = &self.key else {
            return Ok(Vec::new());
        };
        find_with_key(key, c, q, Some(now), expiry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(10);

    fn recv_ok<T>(rx: &mpsc::Receiver<T>) -> Result<T> {
        Ok(rx.recv_timeout(WAIT)?)
    }

    fn vault_row(c: &Connection) -> Result<(Vec<u8>, Vec<u8>)> {
        Ok(c.query_row(
            "SELECT salt,wrapped FROM vault WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    }

    fn file_contains(dir: &std::path::Path, needles: &[&str]) -> Result<Option<String>> {
        for entry in dir.read_dir()? {
            let path = entry?.path();
            if path.is_file() {
                let bytes = std::fs::read(path)?;
                for needle in needles {
                    if bytes.windows(needle.len()).any(|w| w == needle.as_bytes()) {
                        return Ok(Some((*needle).to_owned()));
                    }
                }
            }
        }
        Ok(None)
    }

    fn schema_columns(c: &Connection, table: &str) -> Result<Vec<(String, String)>> {
        let mut stmt = c.prepare(&format!("PRAGMA table_info({table})"))?;
        Ok(stmt
            .query_map([], |r| Ok((r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    fn open_wal_db(path: &std::path::Path) -> Result<Connection> {
        let c = Connection::open(path)?;
        c.busy_timeout(Duration::from_millis(500))?;
        c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
        Ok(c)
    }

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

    #[test]
    fn encrypted_metadata_coverage_and_privacy() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("meta.db");
        let db = open_wal_db(&db_path)?;
        db.execute_batch(include_str!("../sql/vault.sql"))?;

        // Verify schema remains strictly identical to sql/vault.sql.
        assert_eq!(
            schema_columns(&db, "vault")?,
            vec![
                ("singleton".into(), "INTEGER".into()),
                ("salt".into(), "BLOB".into()),
                ("memory_kib".into(), "INTEGER".into()),
                ("iterations".into(), "INTEGER".into()),
                ("lanes".into(), "INTEGER".into()),
                ("wrapped".into(), "BLOB".into()),
            ]
        );
        assert_eq!(
            schema_columns(&db, "secrets")?,
            vec![
                ("id".into(), "INTEGER".into()),
                ("created".into(), "INTEGER".into()),
                ("deleted".into(), "INTEGER".into()),
                ("payload".into(), "BLOB".into()),
            ]
        );

        let mut vault = Vault::default();
        vault.setup(&db, "0042")?;
        vault.insert(&db, -10)?;

        let now = FIXTURE_ORIGIN + 100;
        let rich = SecretRecord {
            title: "alphaGateway".into(),
            tags: vec!["prodToken".into(), "caféOps".into()],
            label: "cobaltLabelOnly".into(),
            description: "gateway rotation handbook".into(),
            private_notes: Some("hiddenNoteCanary".into()),
            note_search_policy: NoteSearchPolicy::Exclude,
            expires_at: Some(now + 60),
            created: FIXTURE_ORIGIN,
            updated: FIXTURE_ORIGIN + 50,
            usage: 7,
            pinned: true,
            value: format!("{MARKER} superSecretValueCanary"),
        };
        let debug_text = format!("{rich:?}");
        for forbidden in [
            "alphaGateway",
            "prodToken",
            "cobaltLabelOnly",
            "gateway rotation handbook",
            "hiddenNoteCanary",
            "superSecretValueCanary",
            MARKER,
        ] {
            assert!(!debug_text.contains(forbidden));
        }

        let vault_debug = format!("{vault:?}");
        assert!(!vault_debug.contains("0042"));

        vault.insert_record(&db, -20, &rich)?;

        let notes_included = SecretRecord {
            title: "betaService".into(),
            tags: vec!["staging".into()],
            label: "serviceLabel".into(),
            description: "service metadata".into(),
            private_notes: Some("indexedNoteCanary".into()),
            note_search_policy: NoteSearchPolicy::Include,
            expires_at: Some(now),
            created: FIXTURE_ORIGIN,
            updated: FIXTURE_ORIGIN + 10,
            usage: 2,
            pinned: false,
            value: "neverSearchableBetaValue".into(),
        };
        vault.insert_record(&db, -30, &notes_included)?;

        let round_trip = vault.get_record(&db, -20)?;
        assert_eq!(round_trip.title, rich.title);
        assert_eq!(round_trip.tags, rich.tags);
        assert_eq!(round_trip.label, rich.label);
        assert_eq!(round_trip.description, rich.description);
        assert_eq!(round_trip.private_notes, rich.private_notes);
        assert_eq!(round_trip.note_search_policy, NoteSearchPolicy::Exclude);
        assert_eq!(round_trip.expires_at, Some(now + 60));
        assert_eq!(round_trip.created, FIXTURE_ORIGIN);
        assert_eq!(round_trip.updated, FIXTURE_ORIGIN + 50);
        assert_eq!(round_trip.usage, 7);
        assert!(round_trip.pinned);
        assert_eq!(round_trip.value, rich.value);

        // Baseline legacy row coexists and decodes cleanly.
        let legacy = vault.get_record(&db, -10)?;
        assert_eq!(legacy.label, LABEL);
        assert_eq!(legacy.value, MARKER);
        assert_eq!(vault.find(&db, LABEL)?, [-10]);

        // Every eligible metadata field matches; private notes respect flag; values never match.
        assert_eq!(vault.find(&db, "alpha")?, [-20]);
        assert_eq!(vault.find(&db, "prodToken")?, [-20]);
        assert_eq!(vault.find(&db, "café")?, [-20]);
        assert_eq!(vault.find(&db, "cobaltLabelOnly")?, [-20]);
        assert_eq!(vault.find(&db, "handbook")?, [-20]);
        assert!(vault.find(&db, "hiddenNoteCanary")?.is_empty());
        assert_eq!(vault.find(&db, "indexedNoteCanary")?, [-30]);
        assert!(vault.find(&db, "superSecretValueCanary")?.is_empty());
        assert!(vault.find(&db, "neverSearchableBetaValue")?.is_empty());
        assert!(vault.find(&db, MARKER)?.is_empty());

        // Expiry boundary: expires_at <= now is excluded under ActiveOnly.
        assert_eq!(
            vault.find_at(&db, "betaService", now - 1, ExpiryPolicy::ActiveOnly)?,
            [-30]
        );
        assert!(
            vault
                .find_at(&db, "betaService", now, ExpiryPolicy::ActiveOnly)?
                .is_empty()
        );
        assert_eq!(
            vault.find_at(&db, "betaService", now, ExpiryPolicy::IncludeExpired)?,
            [-30]
        );
        assert_eq!(
            vault.find_at(&db, "alphaGateway", now, ExpiryPolicy::ActiveOnly)?,
            [-20]
        );
        assert!(
            vault
                .find_at(&db, "alphaGateway", now + 60, ExpiryPolicy::ActiveOnly)?
                .is_empty()
        );

        // Validation guards.
        let mut bad_title = rich.clone();
        bad_title.title = "   ".into();
        assert!(vault.insert_record(&db, -40, &bad_title).is_err());

        let mut bad_updated = rich.clone();
        bad_updated.updated = rich.created - 1;
        assert!(vault.insert_record(&db, -41, &bad_updated).is_err());

        let mut bad_expiry = rich.clone();
        bad_expiry.expires_at = Some(rich.created - 1);
        assert!(vault.insert_record(&db, -42, &bad_expiry).is_err());

        // Tampered created column on v2 record is detected.
        db.execute(
            "UPDATE secrets SET created = ?1 WHERE id = -20",
            [FIXTURE_ORIGIN + 999],
        )?;
        assert!(vault.get_record(&db, -20).is_err());
        assert!(vault.find(&db, "alpha").is_err());
        db.execute(
            "UPDATE secrets SET created = ?1 WHERE id = -20",
            [FIXTURE_ORIGIN],
        )?;
        assert_eq!(vault.find(&db, "alpha")?, [-20]);

        // Malformed v2 payload fails instead of falling back to legacy parsing.
        let key = vault.key.as_ref().ok_or("locked")?;
        let bad_blob = seal(key, &(-50_i64).to_le_bytes(), &[PAYLOAD_V2, b'{', b'x'])?;
        db.execute(
            "INSERT INTO secrets(id,created,payload) VALUES(-50,?1,?2)",
            params![FIXTURE_ORIGIN, bad_blob],
        )?;
        assert!(vault.find(&db, "").is_err());
        db.execute("DELETE FROM secrets WHERE id = -50", [])?;

        // No plaintext leakage in DB/WAL files.
        drop(db);
        let leaked = file_contains(
            dir.path(),
            &[
                MARKER,
                LABEL,
                "alphaGateway",
                "prodToken",
                "cobaltLabelOnly",
                "gateway rotation handbook",
                "hiddenNoteCanary",
                "indexedNoteCanary",
                "superSecretValueCanary",
                "neverSearchableBetaValue",
            ],
        )?;
        assert_eq!(leaked, None);
        Ok(())
    }

    #[test]
    fn encrypted_record_ranking_uses_shared_score() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(include_str!("../sql/vault.sql"))?;
        let mut vault = Vault::default();
        vault.setup(&db, "0042")?;

        let t0 = FIXTURE_ORIGIN;
        let make = |title: &str,
                    tags: Vec<&str>,
                    label: &str,
                    description: &str,
                    updated: i64,
                    usage: u64,
                    pinned: bool| SecretRecord {
            title: title.into(),
            tags: tags.into_iter().map(str::to_owned).collect(),
            label: label.into(),
            description: description.into(),
            private_notes: None,
            note_search_policy: NoteSearchPolicy::Exclude,
            expires_at: None,
            created: t0,
            updated,
            usage,
            pinned,
            value: String::new(),
        };
        let records = [
            // Secondary-only match (rank 0), even though pinned, newest, and most used.
            (-1, make("other", vec![], "needle", "", t0 + 500, 99, true)),
            // Primary rank 1, unpinned, older.
            (-2, make("needleBox", vec![], "", "", t0 + 10, 1, false)),
            // Primary rank 1, pinned, older than -4.
            (-3, make("needleKey", vec![], "", "", t0 + 5, 1, true)),
            // Primary rank 1, unpinned, newer than -2.
            (-4, make("needleApi", vec![], "", "", t0 + 20, 1, false)),
            // Primary rank 1, unpinned, same updated as -4, higher usage.
            (-5, make("needleCli", vec![], "", "", t0 + 20, 10, false)),
            // Exact tie with -5 on rank, pinned, updated, usage -> lower id (-6) wins.
            (-6, make("needleWeb", vec![], "", "", t0 + 20, 10, false)),
            // Primary rank 2 for "needle deploy" via title + tag.
            (-7, make("needle", vec!["deploy"], "", "", t0 + 1, 0, false)),
            // Primary rank 1 for "needle deploy" (description only for "deploy"), despite pinned + newest + high usage.
            (-8, make("needle", vec![], "", "deploy", t0 + 500, 99, true)),
        ];

        for (id, rec) in &records {
            vault.insert_record(&db, *id, rec)?;
        }

        // Verify shared search::score directly.
        assert_eq!(score("needle deploy", "", "needle deploy"), Some(2));
        assert_eq!(score("needle", "deploy", "needle deploy"), Some(1));
        assert_eq!(score("needleBox", "", "needle"), Some(1));
        assert_eq!(score("other", "needle", "needle"), Some(0));

        // Rank 2 (-7) beats rank 1 (-8) even though -8 is pinned, newer, and more used.
        assert_eq!(vault.find(&db, "needle deploy")?, [-7, -8]);
        // Single-term query: rank 1 pinned (-8, -3) before unpinned updated DESC, usage DESC, id ASC; rank 0 (-1) last.
        assert_eq!(vault.find(&db, "needle")?, [-8, -3, -6, -5, -4, -2, -7, -1]);
        // Empty query falls back to pinned DESC, updated DESC, usage DESC, id ASC.
        assert_eq!(vault.find(&db, "   ")?, [-8, -1, -3, -6, -5, -4, -2, -7]);
        // Operator / punctuation queries match shared score (no matches).
        for q in ["***", "needle OR missing", "' ; DROP TABLE secrets; --"] {
            assert!(vault.find(&db, q)?.is_empty());
        }

        // Baseline legacy rows keep exact (Reverse(rank), id ASC) ordering.
        let legacy_db = Connection::open_in_memory()?;
        legacy_db.execute_batch(include_str!("../sql/vault.sql"))?;
        let mut legacy_vault = Vault::default();
        legacy_vault.setup(&legacy_db, "0042")?;
        for id in [-10_i64, -20, -30] {
            legacy_vault.insert(&legacy_db, id)?;
        }
        assert_eq!(legacy_vault.find(&legacy_db, LABEL)?, [-30, -20, -10]);
        Ok(())
    }

    #[test]
    fn pin_change_rewrap_rollback_and_old_snapshot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let live_path = dir.path().join("live.db");
        let snap_path = dir.path().join("old_snap.db");

        let live = open_wal_db(&live_path)?;
        live.execute_batch(include_str!("../sql/vault.sql"))?;
        let mut vault = Vault::default();
        vault.setup(&live, "0042")?;
        vault.insert(&live, -10)?;
        let rich = SecretRecord {
            title: "rewrapRecord".into(),
            tags: vec!["rotation".into()],
            label: "rewrapLabel".into(),
            description: "survives pin change".into(),
            private_notes: Some("rewrapPrivateNote".into()),
            note_search_policy: NoteSearchPolicy::Exclude,
            expires_at: None,
            created: FIXTURE_ORIGIN,
            updated: FIXTURE_ORIGIN,
            usage: 0,
            pinned: false,
            value: "rewrapSecretValue".into(),
        };
        vault.insert_record(&live, -20, &rich)?;

        // Snapshot before PIN change still holds the old credential.
        {
            let mut snap = open_wal_db(&snap_path)?;
            let backup = rusqlite::backup::Backup::new(&live, &mut snap)?;
            backup.run_to_completion(128, Duration::ZERO, None)?;
        }

        let initial_row = vault_row(&live)?;
        let initial_epoch = vault.epoch();

        // Wrong old PIN and invalid new PIN fail without mutating DB or epoch.
        assert!(vault.change_pin(&live, "9999", "1337").is_err());
        assert!(vault.change_pin(&live, "0042", "13").is_err());
        assert!(vault.change_pin(&live, "42", "1337").is_err());
        assert_eq!(vault_row(&live)?, initial_row);
        assert!(vault.accepts(initial_epoch));

        // Refuse uncommitted caller transaction.
        live.execute_batch("BEGIN")?;
        let in_tx = vault.change_pin(&live, "0042", "1337");
        live.execute_batch("ROLLBACK")?;
        assert!(in_tx.is_err());
        assert_eq!(vault_row(&live)?, initial_row);
        assert!(vault.accepts(initial_epoch));

        // Mid-update failure rolls back cleanly leaving old PIN and epoch intact.
        live.execute_batch(
            "CREATE TEMP TRIGGER fail_vault_update AFTER UPDATE ON vault
             BEGIN SELECT RAISE(ABORT, 'injected vault update failure'); END;",
        )?;
        let failed = vault.change_pin(&live, "0042", "1337");
        live.execute_batch("DROP TRIGGER temp.fail_vault_update")?;
        assert!(failed.is_err());
        assert_eq!(vault_row(&live)?, initial_row);
        assert!(vault.accepts(initial_epoch));

        // Successful transactional rewrap changes salt + wrapped and advances epoch.
        vault.change_pin(&live, "0042", "1337")?;
        assert!(!vault.accepts(initial_epoch));
        let rewrapped_row = vault_row(&live)?;
        assert_ne!(rewrapped_row.0, initial_row.0);
        assert_ne!(rewrapped_row.1, initial_row.1);

        // Existing secrets remain accessible while still unlocked.
        assert_eq!(vault.find(&live, LABEL)?, [-10]);
        assert_eq!(vault.find(&live, "rewrapRecord")?, [-20]);
        assert_eq!(vault.get_record(&live, -20)?.value, "rewrapSecretValue");

        // Mismatched unlocked vault refuses to rewrap a database with a different data key.
        let other_path = dir.path().join("other.db");
        let other = open_wal_db(&other_path)?;
        other.execute_batch(include_str!("../sql/vault.sql"))?;
        let mut other_vault = Vault::default();
        other_vault.setup(&other, "0042")?;
        let other_row_before = vault_row(&other)?;
        assert!(vault.change_pin(&other, "0042", "8888").is_err());
        assert_eq!(vault_row(&other)?, other_row_before);
        drop(other_vault);
        drop(other);

        let snap = open_wal_db(&snap_path)?;

        // Locked vault refuses change_pin.
        vault.lock();
        assert!(vault.change_pin(&live, "1337", "2468").is_err());

        // Live DB rejects old PIN and accepts new PIN.
        assert!(vault.unlock(&live, "0042").is_err());
        vault.unlock(&live, "1337")?;
        assert_eq!(vault.find(&live, LABEL)?, [-10]);
        assert_eq!(vault.get_record(&live, -20)?.value, "rewrapSecretValue");
        assert!(vault.find(&live, "rewrapSecretValue")?.is_empty());

        // Old snapshot rejects new PIN and still unlocks with old credential.
        let mut snap_vault = Vault::default();
        assert!(snap_vault.unlock(&snap, "1337").is_err());
        snap_vault.unlock(&snap, "0042")?;
        assert_eq!(snap_vault.find(&snap, LABEL)?, [-10]);
        assert_eq!(
            snap_vault.get_record(&snap, -20)?.value,
            "rewrapSecretValue"
        );
        assert!(snap_vault.find(&snap, "rewrapPrivateNote")?.is_empty());

        drop(snap);
        drop(live);
        assert_eq!(
            file_contains(
                dir.path(),
                &[MARKER, LABEL, "rewrapSecretValue", "rewrapPrivateNote"]
            )?,
            None
        );
        Ok(())
    }

    #[test]
    fn zeroized_buffers_scrub_on_drop() {
        let mut record = SecretRecord {
            title: "scrubTitle".into(),
            tags: vec!["scrubTag".into()],
            label: "scrubLabel".into(),
            description: "scrubDescription".into(),
            private_notes: Some("scrubNote".into()),
            note_search_policy: NoteSearchPolicy::Include,
            expires_at: Some(1_800_000_000),
            created: 1_700_000_000,
            updated: 1_700_000_500,
            usage: 42,
            pinned: true,
            value: "scrubValue".into(),
        };
        record.zeroize();
        assert!(record.title.is_empty());
        assert!(record.tags.is_empty());
        assert!(record.label.is_empty());
        assert!(record.description.is_empty());
        assert!(record.private_notes.is_none());
        assert_eq!(record.note_search_policy, NoteSearchPolicy::Exclude);
        assert_eq!(record.expires_at, None);
        assert_eq!(record.created, 0);
        assert_eq!(record.updated, 0);
        assert_eq!(record.usage, 0);
        assert!(!record.pinned);
        assert!(record.value.is_empty());
    }

    #[test]
    fn lock_vs_inflight_write_and_search_race() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("race.db");

        let main_db = open_wal_db(&db_path)?;
        main_db.execute_batch(include_str!("../sql/vault.sql"))?;
        let mut initial_vault = Vault::default();
        initial_vault.setup(&main_db, "0042")?;
        initial_vault.insert(&main_db, -100)?;
        let shared = Arc::new(Mutex::new(initial_vault));

        // Helper for search race: `relock_pin` simulates lock+relock ABA with the same PIN.
        let run_search_race = |relock_pin: Option<&str>| -> Result<Option<Vec<i64>>> {
            let (ready_tx, ready_rx) = mpsc::channel();
            let (go_tx, go_rx) = mpsc::channel();
            let shared_worker = Arc::clone(&shared);
            let path = db_path.clone();

            let published = std::thread::scope(|s| -> Result<Option<Vec<i64>>> {
                let handle = s.spawn(move || -> Result<Option<Vec<i64>>> {
                    let worker_db = open_wal_db(&path)?;
                    let (epoch, key) = {
                        let guard = shared_worker.lock().map_err(|_| "vault mutex poisoned")?;
                        let key = guard.key.clone().ok_or("locked")?;
                        (guard.epoch(), key)
                    };
                    let hits =
                        find_with_key(&key, &worker_db, LABEL, None, ExpiryPolicy::IncludeExpired)?;
                    assert_eq!(hits, [-100]);
                    ready_tx.send(())?;
                    recv_ok(&go_rx)?;
                    let guard = shared_worker.lock().map_err(|_| "vault mutex poisoned")?;
                    Ok(guard.accepts(epoch).then_some(hits))
                });

                recv_ok(&ready_rx)?;
                {
                    let mut guard = shared.lock().map_err(|_| "vault mutex poisoned")?;
                    guard.lock();
                    if let Some(pin) = relock_pin {
                        guard.unlock(&main_db, pin)?;
                    }
                }
                go_tx.send(())?;
                handle.join().map_err(|_| "worker panicked")?
            })?;
            Ok(published)
        };

        // Case A: search loses to lock.
        assert_eq!(run_search_race(None)?, None);
        {
            let mut guard = shared.lock().map_err(|_| "vault mutex poisoned")?;
            guard.unlock(&main_db, "0042")?;
        }

        // Case B: search loses to lock + immediate relock with the same PIN (epoch ABA).
        assert_eq!(run_search_race(Some("0042"))?, None);

        // Helper for in-flight write race.
        enum Intervention {
            LockOnly,
            LockAndRelock,
            ChangePin,
            None,
        }
        let run_write_race = |id: i64, intervention: Intervention| -> Result<bool> {
            let (ready_tx, ready_rx) = mpsc::channel();
            let (go_tx, go_rx) = mpsc::channel();
            let shared_worker = Arc::clone(&shared);
            let path = db_path.clone();

            std::thread::scope(|s| -> Result<bool> {
                let handle = s.spawn(move || -> Result<bool> {
                    let worker_db = open_wal_db(&path)?;
                    let (epoch, key) = {
                        let guard = shared_worker.lock().map_err(|_| "vault mutex poisoned")?;
                        let key = guard.key.clone().ok_or("locked")?;
                        (guard.epoch(), key)
                    };
                    let rec = SecretRecord {
                        title: format!("raceRecord{id}"),
                        tags: Vec::new(),
                        label: LABEL.into(),
                        description: String::new(),
                        private_notes: None,
                        note_search_policy: NoteSearchPolicy::Exclude,
                        expires_at: None,
                        created: FIXTURE_ORIGIN,
                        updated: FIXTURE_ORIGIN,
                        usage: 0,
                        pinned: false,
                        value: "raceSecretValue".into(),
                    };
                    // Perform encryption off-lock to simulate real in-flight work.
                    let blob = seal_v2(&key, id, &rec)?;
                    ready_tx.send(())?;
                    recv_ok(&go_rx)?;
                    let guard = shared_worker.lock().map_err(|_| "vault mutex poisoned")?;
                    if !guard.accepts(epoch) {
                        return Ok(false);
                    }
                    worker_db.execute(
                        "INSERT INTO secrets(id,created,payload) VALUES(?,?,?)",
                        params![id, rec.created, blob],
                    )?;
                    Ok(true)
                });

                recv_ok(&ready_rx)?;
                match intervention {
                    Intervention::LockOnly => {
                        let mut guard = shared.lock().map_err(|_| "vault mutex poisoned")?;
                        guard.lock();
                    }
                    Intervention::LockAndRelock => {
                        let mut guard = shared.lock().map_err(|_| "vault mutex poisoned")?;
                        guard.lock();
                        guard.unlock(&main_db, "0042")?;
                    }
                    Intervention::ChangePin => {
                        let mut guard = shared.lock().map_err(|_| "vault mutex poisoned")?;
                        guard.change_pin(&main_db, "0042", "1337")?;
                    }
                    Intervention::None => {}
                }
                go_tx.send(())?;
                handle.join().map_err(|_| "worker panicked")?
            })
        };

        let exists = |id: i64| -> Result<i64> {
            Ok(
                main_db.query_row("SELECT count(*) FROM secrets WHERE id=?1", [id], |r| {
                    r.get(0)
                })?,
            )
        };

        // Case C: write rejected on lock.
        assert!(!run_write_race(-501, Intervention::LockOnly)?);
        assert_eq!(exists(-501)?, 0);
        shared
            .lock()
            .map_err(|_| "vault mutex poisoned")?
            .unlock(&main_db, "0042")?;

        // Case D: write rejected on lock + relock ABA.
        assert!(!run_write_race(-502, Intervention::LockAndRelock)?);
        assert_eq!(exists(-502)?, 0);

        // Case E: positive control with no lock commits and is searchable.
        assert!(run_write_race(-503, Intervention::None)?);
        assert_eq!(exists(-503)?, 1);

        // Case F: write rejected after change_pin advances epoch.
        assert!(!run_write_race(-504, Intervention::ChangePin)?);
        assert_eq!(exists(-504)?, 0);

        let guard = shared.lock().map_err(|_| "vault mutex poisoned")?;
        assert_eq!(guard.find(&main_db, "raceRecord")?, [-503]);
        Ok(())
    }
}

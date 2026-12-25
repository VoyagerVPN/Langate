use std::{
    collections::{HashSet, VecDeque},
    io::Read,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use flate2::read::ZlibDecoder;
use rand::{Rng, RngCore, rngs::OsRng};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use unicode_normalization::UnicodeNormalization;

use crate::{engine::EngineBackend, error::ApiError};

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    })
}

pub fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_printable(value: &str) -> bool {
    value.chars().all(|c| {
        if c == ' ' {
            return true;
        }
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{00A0}' | '\u{1680}') {
            return false;
        }
        if ('\u{2000}'..='\u{200F}').contains(&c)
            || ('\u{202A}'..='\u{202F}').contains(&c)
            || ('\u{205F}'..='\u{206F}').contains(&c)
            || c == '\u{3000}'
            || c == '\u{FEFF}'
        {
            return false;
        }
        true
    })
}

pub fn digest(value: Option<&str>) -> Result<String, ApiError> {
    let Some(value) = value else {
        return Err(ApiError::forbidden("Invalid credential"));
    };
    if !is_hex(value, 64) {
        return Err(ApiError::forbidden("Invalid credential"));
    }
    Ok(hex::encode(Sha256::digest(value.as_bytes())))
}

pub fn network_name(value: Option<&str>) -> Result<String, ApiError> {
    let Some(raw) = value else {
        return Err(ApiError::bad_request(
            "Expected a network name (1 to 64 characters)",
        ));
    };
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if !is_printable(raw) || !(1..=64).contains(&count) {
        return Err(ApiError::bad_request(
            "Expected a network name (1 to 64 characters)",
        ));
    }
    Ok(trimmed.to_owned())
}

pub fn nickname(value: Option<&str>) -> Result<String, ApiError> {
    let Some(raw) = value else {
        return Err(ApiError::bad_request("Invalid nickname"));
    };
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if !is_printable(raw) || !(1..=32).contains(&count) {
        return Err(ApiError::bad_request("Invalid nickname"));
    }
    Ok(trimmed.to_owned())
}

pub fn name_key(name: &str) -> String {
    caseless::default_case_fold_str(name.trim())
        .nfc()
        .collect()
}

pub fn password_hash(password: &str, salt: &[u8]) -> Result<Vec<u8>, ApiError> {
    let bytes = password.as_bytes();
    if bytes.is_empty() || bytes.len() > 512 {
        return Err(ApiError::bad_request("Invalid network password"));
    }
    let params = scrypt::Params::new(15, 8, 1, 32)
        .map_err(|_| ApiError::unavailable("Local service unavailable"))?;
    let mut output = vec![0u8; 32];
    scrypt::scrypt(bytes, salt, &params, &mut output)
        .map_err(|_| ApiError::unavailable("Local service unavailable"))?;
    Ok(output)
}

pub fn validate_ssh_public_key(value: Option<&str>) -> Result<String, ApiError> {
    let Some(raw) = value else {
        return Err(ApiError::bad_request("Invalid SSH public key"));
    };
    let Some(encoded) = raw.strip_prefix("ssh-ed25519 ") else {
        return Err(ApiError::bad_request("Invalid SSH public key"));
    };
    if encoded.len() != 68
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err(ApiError::bad_request("Invalid SSH public key"));
    }
    let wire = BASE64
        .decode(encoded)
        .map_err(|_| ApiError::bad_request("Invalid SSH public key"))?;
    const PREFIX: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";
    if wire.len() != 51 || !wire.starts_with(PREFIX) {
        return Err(ApiError::bad_request("Invalid SSH public key"));
    }
    Ok(raw.to_owned())
}

pub fn validate_ssh_grant(value: Option<&Value>) -> Result<Value, ApiError> {
    let Some(obj) = value.and_then(Value::as_object) else {
        return Err(ApiError::bad_request("Invalid SSH grant"));
    };
    let Some(login) = obj.get("login").and_then(Value::as_str) else {
        return Err(ApiError::bad_request("Invalid SSH grant"));
    };
    let login_len = login.chars().count();
    let valid_login = (1..=64).contains(&login_len)
        && !login.starts_with(' ')
        && !login.ends_with(' ')
        && login
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-' | ' '));

    let port = obj
        .get("port")
        .and_then(|v| (!v.is_boolean()).then(|| v.as_i64()).flatten())
        .filter(|p| (1024..=65535).contains(p));
    let seconds = obj
        .get("seconds")
        .and_then(|v| (!v.is_boolean()).then(|| v.as_i64()).flatten())
        .filter(|s| matches!(*s, 0 | 900 | 3600 | 10800 | 86400));
    let certificate = obj
        .get("certificate")
        .and_then(Value::as_str)
        .filter(|cert| validate_ssh_cert(cert));

    if !valid_login || port.is_none() || seconds.is_none() || certificate.is_none() {
        return Err(ApiError::bad_request("Invalid SSH grant"));
    }

    let host_key = validate_ssh_public_key(obj.get("host_key").and_then(Value::as_str))?;
    Ok(json!({
        "login": login,
        "port": port.unwrap(),
        "seconds": seconds.unwrap(),
        "certificate": certificate.unwrap(),
        "host_key": host_key,
    }))
}

fn validate_ssh_cert(cert: &str) -> bool {
    let Some(rest) = cert.strip_prefix("ssh-ed25519-cert-v01@openssh.com ") else {
        return false;
    };
    let trimmed = rest.trim_end_matches('=');
    let pad = rest.len() - trimmed.len();
    pad <= 2
        && (4..=1200).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn prepare_ssh(db: &Connection) -> rusqlite::Result<()> {
    const NEW_STATES: &str = "('pending','rejected','cancelled','granted','revoked','expired')";
    let old_requests: Option<String> = db
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name='ssh_requests'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let migrate_requests = old_requests
        .as_deref()
        .is_some_and(|sql| !sql.contains("'granted'"));
    if migrate_requests {
        db.execute(
            "ALTER TABLE ssh_requests RENAME TO ssh_requests_previous",
            [],
        )?;
    }
    db.execute(
        &format!(
            "CREATE TABLE IF NOT EXISTS ssh_requests (
                id TEXT PRIMARY KEY,
                requester TEXT NOT NULL REFERENCES members(session) ON DELETE CASCADE,
                recipient TEXT NOT NULL REFERENCES members(session) ON DELETE CASCADE,
                state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN {NEW_STATES}),
                requested_at INTEGER NOT NULL DEFAULT 0,
                public_key TEXT,
                grant TEXT,
                expires_at INTEGER,
                UNIQUE(requester, recipient)
            )"
        ),
        [],
    )?;
    if migrate_requests {
        let mut stmt = db.prepare("PRAGMA table_info(ssh_requests_previous)")?;
        let columns: HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<rusqlite::Result<_>>()?;
        drop(stmt);
        let requested_at = if columns.contains("requested_at") {
            "requested_at"
        } else {
            "0"
        };
        let public_key = if columns.contains("public_key") {
            "public_key"
        } else {
            "NULL"
        };
        db.execute(
            &format!(
                "INSERT INTO ssh_requests(id,requester,recipient,state,requested_at,public_key)
                 SELECT id,requester,recipient,state,{requested_at},{public_key} FROM ssh_requests_previous"
            ),
            [],
        )?;
        db.execute("DROP TABLE ssh_requests_previous", [])?;
    }
    db.execute(
        "CREATE INDEX IF NOT EXISTS ssh_request_recipient ON ssh_requests(recipient)",
        [],
    )?;

    let old_history: Option<String> = db
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name='ssh_history'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let migrate_history = old_history
        .as_deref()
        .is_some_and(|sql| !sql.contains("'granted'"));
    if migrate_history {
        db.execute(
            "ALTER TABLE ssh_history RENAME TO ssh_history_previous",
            [],
        )?;
    }
    db.execute(
        &format!(
            "CREATE TABLE IF NOT EXISTS ssh_history (
                id TEXT NOT NULL,
                requester TEXT NOT NULL REFERENCES members(session) ON DELETE CASCADE,
                recipient TEXT NOT NULL REFERENCES members(session) ON DELETE CASCADE,
                state TEXT NOT NULL CHECK(state IN {NEW_STATES}),
                occurred_at INTEGER NOT NULL,
                PRIMARY KEY(id, state)
            )"
        ),
        [],
    )?;
    if migrate_history {
        db.execute(
            "INSERT INTO ssh_history(id,requester,recipient,state,occurred_at)
             SELECT id,requester,recipient,state,occurred_at FROM ssh_history_previous ORDER BY rowid",
            [],
        )?;
        db.execute("DROP TABLE ssh_history_previous", [])?;
    }
    db.execute(
        "CREATE INDEX IF NOT EXISTS ssh_history_requester ON ssh_history(requester, occurred_at)",
        [],
    )?;
    db.execute(
        "CREATE INDEX IF NOT EXISTS ssh_history_recipient ON ssh_history(recipient, occurred_at)",
        [],
    )?;
    Ok(())
}

fn ensure_schema(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS networks (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            name_key TEXT UNIQUE NOT NULL,
            subnet INTEGER UNIQUE NOT NULL,
            link INTEGER DEFAULT 1,
            qr INTEGER DEFAULT 0,
            salt BLOB,
            verifier BLOB,
            avatar BLOB,
            revision TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS tickets (
            token TEXT PRIMARY KEY,
            network TEXT REFERENCES networks(id),
            source TEXT NOT NULL,
            expires INTEGER NOT NULL,
            session TEXT UNIQUE
        );
        CREATE TABLE IF NOT EXISTS members (
            session TEXT PRIMARY KEY,
            network TEXT REFERENCES networks(id),
            node TEXT NOT NULL,
            address INTEGER NOT NULL,
            nick TEXT NOT NULL,
            seen INTEGER NOT NULL,
            role TEXT DEFAULT 'member',
            removing INTEGER DEFAULT 0,
            UNIQUE(network, node),
            UNIQUE(network, address)
        );
        CREATE UNIQUE INDEX IF NOT EXISTS sole_owner ON members(network) WHERE role='owner';
        CREATE TABLE IF NOT EXISTS aliases (
            session TEXT PRIMARY KEY REFERENCES members(session) ON DELETE CASCADE,
            nick TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS departed (session TEXT PRIMARY KEY);",
    )?;
    prepare_ssh(db)?;
    Ok(())
}

fn expire_ssh(db: &Connection, now: i64) -> rusqlite::Result<()> {
    let mut stmt = db.prepare(
        "UPDATE ssh_requests SET state='expired', grant=NULL
         WHERE state='granted' AND expires_at<=?1
         RETURNING id, requester, recipient, expires_at",
    )?;
    let expired: Vec<(String, String, String, i64)> = stmt
        .query_map(params![now], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);
    let mut insert = db.prepare(
        "INSERT OR IGNORE INTO ssh_history(id,requester,recipient,state,occurred_at)
         VALUES(?1,?2,?3,'expired',?4)",
    )?;
    for (id, requester, recipient, expires_at) in expired {
        insert.execute(params![id, requester, recipient, expires_at])?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct SshSummaryRow {
    id: String,
    requester: String,
    recipient: String,
    state: String,
    occurred_at: i64,
    public_key: Option<String>,
    grant: Option<String>,
    expires_at: Option<i64>,
}

fn ssh_summary_json(row: &SshSummaryRow) -> Result<Value, ApiError> {
    let mut map = Map::new();
    map.insert("id".into(), Value::String(row.id.clone()));
    map.insert("requester".into(), Value::String(row.requester.clone()));
    map.insert("recipient".into(), Value::String(row.recipient.clone()));
    map.insert("state".into(), Value::String(row.state.clone()));
    map.insert("occurred_at".into(), Value::from(row.occurred_at));
    if let Some(pk) = &row.public_key {
        map.insert("public_key".into(), Value::String(pk.clone()));
    }
    if let Some(grant_raw) = &row.grant {
        let mut parsed: Map<String, Value> = serde_json::from_str(grant_raw)
            .map_err(|_| ApiError::unavailable("Local service unavailable"))?;
        parsed.insert(
            "expires_at".into(),
            match row.expires_at {
                Some(ts) => Value::from(ts),
                None => Value::Null,
            },
        );
        map.insert("grant".into(), Value::Object(parsed));
    }
    Ok(Value::Object(map))
}

fn map_sqlite_error(err: rusqlite::Error) -> ApiError {
    tracing::warn!(error = %err, "sqlite operation failed");
    ApiError::unavailable("Local service unavailable")
}

pub struct LoginBudget {
    attempts: usize,
    window: Duration,
    recent: Mutex<VecDeque<Instant>>,
    slots: Arc<Semaphore>,
}

pub struct LoginPermit {
    _permit: OwnedSemaphorePermit,
}

impl LoginBudget {
    pub fn new(attempts: usize, window_secs: u64) -> Self {
        Self {
            attempts,
            window: Duration::from_secs(window_secs),
            recent: Mutex::new(VecDeque::new()),
            slots: Arc::new(Semaphore::new(2)),
        }
    }

    pub fn admit(&self) -> Result<LoginPermit, ApiError> {
        let mut recent = self.recent.lock().expect("login budget mutex poisoned");
        let now = Instant::now();
        while let Some(&front) = recent.front() {
            if now.saturating_duration_since(front) >= self.window {
                recent.pop_front();
            } else {
                break;
            }
        }
        if recent.len() >= self.attempts {
            return Err(ApiError::too_many_requests("Too many login attempts"));
        }
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::too_many_requests("Too many login attempts"))?;
        recent.push_back(now);
        Ok(LoginPermit { _permit: permit })
    }
}

pub struct Networks {
    path: PathBuf,
    engine: Arc<dyn EngineBackend>,
    clock: Clock,
    key_locks: Vec<Arc<AsyncMutex<()>>>,
}

impl Networks {
    pub fn new(path: impl Into<PathBuf>, engine: Arc<dyn EngineBackend>, clock: Clock) -> Self {
        let key_locks = (0..256).map(|_| Arc::new(AsyncMutex::new(()))).collect();
        Self {
            path: path.into(),
            engine,
            clock,
            key_locks,
        }
    }

    pub fn now(&self) -> i64 {
        (self.clock)()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn engine(&self) -> &Arc<dyn EngineBackend> {
        &self.engine
    }

    fn key_lock(&self, key: &str) -> Arc<AsyncMutex<()>> {
        let bucket = u8::from_str_radix(&key[..2], 16).unwrap_or(0) as usize;
        self.key_locks[bucket].clone()
    }

    async fn transaction<F, T>(&self, f: F) -> Result<T, ApiError>
    where
        F: FnOnce(&Connection) -> Result<T, ApiError> + Send + 'static,
        T: Send + 'static,
    {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|_| ApiError::unavailable("Local service unavailable"))?;
            }
            let db = Connection::open(&path).map_err(map_sqlite_error)?;
            db.busy_timeout(Duration::from_secs(8))
                .map_err(map_sqlite_error)?;
            db.execute_batch("PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;")
                .map_err(map_sqlite_error)?;
            ensure_schema(&db).map_err(map_sqlite_error)?;
            match f(&db) {
                Ok(value) => {
                    db.execute_batch("COMMIT;").map_err(map_sqlite_error)?;
                    Ok(value)
                }
                Err(err) => {
                    let _ = db.execute_batch("ROLLBACK;");
                    Err(err)
                }
            }
        })
        .await
        .map_err(|_| ApiError::unavailable("Local service unavailable"))?
    }

    pub async fn list_groups(&self) -> Result<Vec<(String, u32)>, ApiError> {
        self.transaction(|db| {
            let mut stmt = db
                .prepare("SELECT id, subnet FROM networks ORDER BY id")
                .map_err(map_sqlite_error)?;
            let rows = stmt
                .query_map([], |row| {
                    let id: String = row.get(0)?;
                    let subnet: i64 = row.get(1)?;
                    Ok((id, subnet as u32))
                })
                .map_err(map_sqlite_error)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_sqlite_error)?;
            Ok(rows)
        })
        .await
    }

    pub async fn create_group(
        &self,
        group: &str,
        name_raw: Option<&str>,
    ) -> Result<(u16, Value), ApiError> {
        if !is_hex(group, 32) {
            return Err(ApiError::bad_request("Invalid group ID"));
        }
        let name = network_name(name_raw)?;
        let group_owned = group.to_owned();
        let (status, payload) = self
            .transaction(move |db| {
                if let Some(existing) = db
                    .query_row(
                        "SELECT name FROM networks WHERE id=?1",
                        params![group_owned],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()
                    .map_err(map_sqlite_error)?
                {
                    if existing != name {
                        return Err(ApiError::conflict("Group already exists with another name"));
                    }
                    return Ok((200u16, json!({ "id": group_owned })));
                }
                let nk = name_key(&name);
                if db
                    .query_row(
                        "SELECT 1 FROM networks WHERE name_key=?1",
                        params![nk],
                        |_| Ok(()),
                    )
                    .optional()
                    .map_err(map_sqlite_error)?
                    .is_some()
                {
                    return Err(ApiError::conflict("Network name already in use"));
                }
                let mut stmt = db
                    .prepare("SELECT subnet FROM networks")
                    .map_err(map_sqlite_error)?;
                let used: HashSet<i64> = stmt
                    .query_map([], |row| row.get(0))
                    .map_err(map_sqlite_error)?
                    .collect::<rusqlite::Result<_>>()
                    .map_err(map_sqlite_error)?;
                drop(stmt);

                let start: u32 = OsRng.gen_range(0..65536);
                let mut chosen = None;
                for offset in 0..65536u32 {
                    let candidate = (0x0a00_0000u32 + (((start + offset) % 65536) << 8)) as i64;
                    if !used.contains(&candidate) {
                        chosen = Some(candidate);
                        break;
                    }
                }
                let Some(subnet) = chosen else {
                    return Err(ApiError::conflict("No available subnet"));
                };
                db.execute(
                    "INSERT INTO networks(id,name,name_key,subnet) VALUES(?1,?2,?3,?4)",
                    params![group_owned, name, nk, subnet],
                )
                .map_err(map_sqlite_error)?;
                Ok((201u16, json!({ "id": group_owned })))
            })
            .await?;

        let groups = self.list_groups().await?;
        self.engine.sync_groups(&groups).await?;
        Ok((status, payload))
    }

    fn mint(db: &Connection, group: &str, source: &str, now: i64) -> Result<String, ApiError> {
        let token = random_hex(32);
        let token_digest = hex::encode(Sha256::digest(token.as_bytes()));
        db.execute("DELETE FROM tickets WHERE expires<=?1", params![now])
            .map_err(map_sqlite_error)?;
        db.execute(
            "INSERT INTO tickets(token,network,source,expires,session) VALUES(?1,?2,?3,?4,NULL)",
            params![token_digest, group, source, now + 3600],
        )
        .map_err(map_sqlite_error)?;
        Ok(token)
    }

    pub async fn issue(&self, group: &str) -> Result<String, ApiError> {
        let group_owned = group.to_owned();
        let now = self.now();
        self.transaction(move |db| {
            let exists = db
                .query_row(
                    "SELECT 1 FROM networks WHERE id=?1",
                    params![group_owned],
                    |_| Ok(()),
                )
                .optional()
                .map_err(map_sqlite_error)?
                .is_some();
            if !exists {
                return Err(ApiError::not_found("Unknown private network"));
            }
            Self::mint(db, &group_owned, "owner", now)
        })
        .await
    }

    fn ticket(
        db: &Connection,
        token: Option<&str>,
        now: i64,
    ) -> Result<(String, String, Option<String>, i64, String), ApiError> {
        let token_digest = digest(token)?;
        let row = db
            .query_row(
                "SELECT t.token, t.network, t.session, n.subnet, n.name
                 FROM tickets t JOIN networks n ON n.id=t.network
                 WHERE t.token=?1 AND t.expires>?2",
                params![token_digest, now],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_error)?;
        row.ok_or_else(|| ApiError::forbidden("Invalid or expired invitation"))
    }

    pub async fn lookup(&self, token: Option<&str>) -> Result<Value, ApiError> {
        let token_owned = token.map(str::to_owned);
        let now = self.now();
        self.transaction(move |db| {
            let (_, network, _, _, name) = Self::ticket(db, token_owned.as_deref(), now)?;
            Ok(json!({ "id": network, "name": name, "engine": "easytier" }))
        })
        .await
    }

    pub async fn redeem(
        &self,
        token: Option<&str>,
        session: Option<&str>,
        nick: Option<&str>,
    ) -> Result<Value, ApiError> {
        let key = digest(session)?;
        let nick = nickname(nick)?;
        let token_owned = token.map(str::to_owned);
        let now = self.now();
        self.transaction(move |db| {
            let (ticket_token, network, ticket_session, subnet, _) =
                Self::ticket(db, token_owned.as_deref(), now)?;
            if ticket_session.as_deref().is_some_and(|s| s != key) {
                return Err(ApiError::forbidden("Invitation already used"));
            }
            if db
                .query_row(
                    "SELECT 1 FROM departed WHERE session=?1",
                    params![key],
                    |_| Ok(()),
                )
                .optional()
                .map_err(map_sqlite_error)?
                .is_some()
            {
                return Err(ApiError::forbidden("Membership revoked"));
            }
            let existing: Option<String> = db
                .query_row(
                    "SELECT network FROM members WHERE session=?1",
                    params![key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sqlite_error)?;
            match existing {
                None => {
                    let mut stmt = db
                        .prepare("SELECT address FROM members WHERE network=?1")
                        .map_err(map_sqlite_error)?;
                    let occupied: HashSet<i64> = stmt
                        .query_map(params![network], |row| row.get(0))
                        .map_err(map_sqlite_error)?
                        .collect::<rusqlite::Result<_>>()
                        .map_err(map_sqlite_error)?;
                    drop(stmt);
                    let address = (2i64..255)
                        .map(|i| subnet + i)
                        .find(|addr| !occupied.contains(addr))
                        .ok_or_else(|| ApiError::conflict("Network is full"))?;
                    let node = random_hex(5);
                    db.execute(
                        "INSERT INTO members(session,network,node,address,nick,seen)
                         VALUES(?1,?2,?3,?4,?5,?6)",
                        params![key, network, node, address, nick, now],
                    )
                    .map_err(map_sqlite_error)?;
                }
                Some(existing_net) => {
                    if existing_net != network || ticket_session.as_deref() != Some(key.as_str()) {
                        return Err(ApiError::forbidden("Session already enrolled"));
                    }
                }
            }
            db.execute(
                "UPDATE tickets SET session=?1 WHERE token=?2",
                params![key, ticket_token],
            )
            .map_err(map_sqlite_error)?;
            Ok(())
        })
        .await?;

        self.profile(session).await
    }

    pub async fn profile(&self, session: Option<&str>) -> Result<Value, ApiError> {
        let key = digest(session)?;
        let lock = self.key_lock(&key);
        let _guard = lock.lock().await;
        let (network, node, name, address) = self
            .transaction(move |db| {
                db.query_row(
                    "SELECT m.network, m.node, n.name, m.address
                     FROM members m JOIN networks n ON n.id=m.network
                     WHERE m.session=?1 AND m.removing=0",
                    params![key],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sqlite_error)?
                .ok_or_else(|| ApiError::forbidden("Invalid session"))
            })
            .await?;

        let issued = self.engine.issue(&network, &node).await?;
        let ip = Ipv4Addr::from(address as u32).to_string();
        Ok(json!({
            "id": network,
            "node": node,
            "name": name,
            "ip": ip,
            "credential": issued.secret,
            "credential_expires_at": issued.expires_at,
        }))
    }

    pub async fn leave(&self, session: Option<&str>) -> Result<Value, ApiError> {
        let key = digest(session)?;
        self.remove_key(&key).await
    }

    pub async fn remove_key(&self, key: &str) -> Result<Value, ApiError> {
        let lock = self.key_lock(key);
        let _guard = lock.lock().await;
        let key_owned = key.to_owned();
        let target: Option<(String, String)> = self
            .transaction(move |db| {
                if db
                    .query_row(
                        "SELECT 1 FROM departed WHERE session=?1",
                        params![key_owned],
                        |_| Ok(()),
                    )
                    .optional()
                    .map_err(map_sqlite_error)?
                    .is_some()
                {
                    return Ok(None);
                }
                let row: Option<(String, String)> = db
                    .query_row(
                        "SELECT network, node FROM members WHERE session=?1",
                        params![key_owned],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()
                    .map_err(map_sqlite_error)?;
                let Some((network, node)) = row else {
                    return Err(ApiError::forbidden("Invalid membership"));
                };
                db.execute(
                    "UPDATE members SET removing=1 WHERE session=?1",
                    params![key_owned],
                )
                .map_err(map_sqlite_error)?;
                Ok(Some((network, node)))
            })
            .await?;

        let Some((network, node)) = target else {
            return Ok(json!({}));
        };
        self.engine.revoke(&network, &node).await?;
        let key_cleanup = key.to_owned();
        self.transaction(move |db| {
            db.execute(
                "INSERT OR IGNORE INTO departed VALUES(?1)",
                params![key_cleanup],
            )
            .map_err(map_sqlite_error)?;
            db.execute(
                "DELETE FROM tickets WHERE session=?1",
                params![key_cleanup],
            )
            .map_err(map_sqlite_error)?;
            db.execute(
                "DELETE FROM members WHERE session=?1",
                params![key_cleanup],
            )
            .map_err(map_sqlite_error)?;
            Ok(())
        })
        .await?;
        Ok(json!({}))
    }

    pub async fn request_ssh(
        &self,
        session: Option<&str>,
        recipient: Option<&str>,
        public_key: Option<&str>,
    ) -> Result<Value, ApiError> {
        let key = digest(session)?;
        let validated_pk = match public_key {
            Some(pk) => Some(validate_ssh_public_key(Some(pk))?),
            None => None,
        };
        let Some(recipient_str) = recipient.filter(|r| is_hex(r, 10)) else {
            return Err(ApiError::bad_request("Invalid participant"));
        };
        let recipient_owned = recipient_str.to_owned();
        let now = self.now();
        self.transaction(move |db| {
            let sender: Option<(String, String)> = db
                .query_row(
                    "SELECT node, network FROM members WHERE session=?1 AND removing=0",
                    params![key],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(map_sqlite_error)?;
            let Some((sender_node, network)) = sender else {
                return Err(ApiError::forbidden("Invalid session"));
            };
            if sender_node == recipient_owned {
                return Err(ApiError::bad_request("Invalid participant"));
            }
            let target_session: Option<String> = db
                .query_row(
                    "SELECT session FROM members WHERE network=?1 AND node=?2 AND removing=0",
                    params![network, recipient_owned],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sqlite_error)?;
            let Some(target_session) = target_session else {
                return Err(ApiError::not_found("Unknown participant"));
            };
            expire_ssh(db, now).map_err(map_sqlite_error)?;
            let new_id = random_hex(16);
            db.execute(
                "INSERT INTO ssh_requests(id, requester, recipient, requested_at, public_key)
                 VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(requester, recipient) DO UPDATE SET
                    id=excluded.id,
                    state='pending',
                    requested_at=excluded.requested_at,
                    public_key=excluded.public_key,
                    grant=NULL,
                    expires_at=NULL
                 WHERE ssh_requests.state NOT IN ('pending','granted')
                    OR (ssh_requests.public_key IS NULL AND excluded.public_key IS NOT NULL)",
                params![new_id, key, target_session, now, validated_pk],
            )
            .map_err(map_sqlite_error)?;

            let (req_id, state, requested_at, stored_pk): (String, String, i64, Option<String>) =
                db.query_row(
                    "SELECT id, state, requested_at, public_key
                     FROM ssh_requests WHERE requester=?1 AND recipient=?2",
                    params![key, target_session],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .map_err(map_sqlite_error)?;
            if state == "granted" {
                return Err(ApiError::conflict("SSH access is already granted"));
            }
            if stored_pk != validated_pk {
                return Err(ApiError::conflict("SSH request already has a key"));
            }
            let mut reply = json!({
                "id": req_id,
                "requester": sender_node,
                "recipient": recipient_owned,
                "state": "pending",
                "occurred_at": requested_at,
            });
            if let Some(pk) = validated_pk {
                reply["public_key"] = Value::String(pk);
            }
            Ok(reply)
        })
        .await
    }

    pub async fn respond_ssh(
        &self,
        session: Option<&str>,
        request_id: Option<&str>,
        decision: Option<&str>,
        grant: Option<Value>,
    ) -> Result<Value, ApiError> {
        let key = digest(session)?;
        let Some(request_id_str) = request_id.filter(|id| is_hex(id, 32)) else {
            return Err(ApiError::bad_request("Invalid SSH request response"));
        };
        let (party, previous, next_state) = match decision {
            Some("cancel") => (Some("requester"), "pending", "cancelled"),
            Some("reject") => (Some("recipient"), "pending", "rejected"),
            Some("approve") => (Some("recipient"), "pending", "granted"),
            Some("revoke") => (None, "granted", "revoked"),
            _ => return Err(ApiError::bad_request("Invalid SSH request response")),
        };
        let request_id_owned = request_id_str.to_owned();
        let decision_owned = decision.unwrap().to_owned();
        let now = self.now();
        self.transaction(move |db| {
            expire_ssh(db, now).map_err(map_sqlite_error)?;
            let row = db
                .query_row(
                    "SELECT r.id, r.state, r.requested_at, r.public_key, r.grant, r.expires_at,
                            r.requester, r.recipient, sender.node, target.node
                     FROM ssh_requests r
                     JOIN members sender ON sender.session=r.requester
                     JOIN members target ON target.session=r.recipient
                     WHERE r.id=?1 AND sender.removing=0 AND target.removing=0",
                    params![request_id_owned],
                    |row| {
                        Ok((
                            SshSummaryRow {
                                id: row.get(0)?,
                                state: row.get(1)?,
                                occurred_at: row.get(2)?,
                                public_key: row.get(3)?,
                                grant: row.get(4)?,
                                expires_at: row.get(5)?,
                                requester: row.get(8)?,
                                recipient: row.get(9)?,
                            },
                            row.get::<_, String>(6)?,
                            row.get::<_, String>(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sqlite_error)?;

            let Some((mut summary, requester_key, recipient_key)) = row else {
                return Err(ApiError::not_found("Unknown SSH request"));
            };
            let allowed = match party {
                Some("requester") => key == requester_key,
                Some("recipient") => key == recipient_key,
                _ => key == requester_key || key == recipient_key,
            };
            if !allowed {
                return Err(ApiError::not_found("Unknown SSH request"));
            }
            if summary.state != previous && summary.state != next_state {
                return Err(ApiError::conflict("SSH request already closed"));
            }

            let mut approval_json: Option<String> = None;
            let mut approval_val: Option<Value> = None;
            let mut grant_seconds: Option<i64> = None;
            if decision_owned == "approve" {
                if summary.public_key.is_none() {
                    return Err(ApiError::bad_request("Invalid SSH grant"));
                }
                let validated = validate_ssh_grant(grant.as_ref())?;
                grant_seconds = validated.get("seconds").and_then(Value::as_i64);
                approval_json = Some(
                    serde_json::to_string(&validated)
                        .map_err(|_| ApiError::unavailable("Local service unavailable"))?,
                );
                approval_val = Some(validated);
            }

            if summary.state == next_state {
                let stored_val = summary
                    .grant
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
                if approval_val != stored_val {
                    return Err(ApiError::conflict("SSH access is already granted"));
                }
                return ssh_summary_json(&summary);
            }

            let expires = match (approval_json.as_ref(), grant_seconds) {
                (Some(_), Some(sec)) if sec > 0 => Some(now + sec),
                _ => None,
            };
            db.execute(
                "UPDATE ssh_requests SET state=?1, grant=?2, expires_at=?3 WHERE id=?4",
                params![next_state, approval_json, expires, request_id_owned],
            )
            .map_err(map_sqlite_error)?;
            db.execute(
                "INSERT OR IGNORE INTO ssh_history(id,requester,recipient,state,occurred_at)
                 VALUES(?1,?2,?3,?4,?5)",
                params![
                    request_id_owned,
                    requester_key,
                    recipient_key,
                    next_state,
                    now
                ],
            )
            .map_err(map_sqlite_error)?;

            summary.state = next_state.to_owned();
            summary.grant = approval_json;
            summary.expires_at = expires;
            ssh_summary_json(&summary)
        })
        .await
    }

    pub async fn sync(
        &self,
        session: Option<&str>,
        nick: Option<&str>,
        avatar_revision: Option<String>,
        network: Option<String>,
        include_ssh: bool,
    ) -> Result<Value, ApiError> {
        let key = digest(session)?;
        let nick = nickname(nick)?;
        let now = self.now();
        self.transaction(move |db| {
            let net_row = db
                .query_row(
                    "SELECT n.id, n.name, n.link, n.qr, n.salt, n.verifier, n.avatar, n.revision
                     FROM members m JOIN networks n ON m.network=n.id
                     WHERE m.session=?1 AND m.removing=0",
                    params![key],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, Option<Vec<u8>>>(4)?,
                            row.get::<_, Option<Vec<u8>>>(5)?,
                            row.get::<_, Option<Vec<u8>>>(6)?,
                            row.get::<_, Option<String>>(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sqlite_error)?;

            let Some((net_id, net_name, link, qr, salt, verifier, avatar, revision)) = net_row
            else {
                if let Some(requested_net) = network.as_deref() {
                    if !requested_net.is_empty()
                        && db
                            .query_row(
                                "SELECT 1 FROM networks WHERE id=?1",
                                params![requested_net],
                                |_| Ok(()),
                            )
                            .optional()
                            .map_err(map_sqlite_error)?
                            .is_none()
                    {
                        return Err(ApiError::gone("Network deleted"));
                    }
                }
                return Err(ApiError::forbidden("Invalid session"));
            };

            db.execute(
                "UPDATE members SET nick=?1, seen=?2 WHERE session=?3",
                params![nick, now, key],
            )
            .map_err(map_sqlite_error)?;

            let mut stmt = db
                .prepare(
                    "SELECT m.node, m.address, COALESCE(a.nick, m.nick) AS display_nick, m.role, m.seen
                     FROM members m LEFT JOIN aliases a ON a.session=m.session
                     WHERE m.network=?1 AND m.removing=0 ORDER BY m.address",
                )
                .map_err(map_sqlite_error)?;
            let members: Vec<Value> = stmt
                .query_map(params![net_id], |row| {
                    let node: String = row.get(0)?;
                    let address: i64 = row.get(1)?;
                    let display_nick: String = row.get(2)?;
                    let role: String = row.get(3)?;
                    let seen: i64 = row.get(4)?;
                    Ok(json!({
                        "node": node,
                        "ip": Ipv4Addr::from(address as u32).to_string(),
                        "nick": display_nick,
                        "role": role,
                        "present": seen > now - 45,
                    }))
                })
                .map_err(map_sqlite_error)?
                .collect::<rusqlite::Result<_>>()
                .map_err(map_sqlite_error)?;
            drop(stmt);

            let mut methods = json!({
                "link": link != 0,
                "qr": qr != 0,
                "password": verifier.as_ref().is_some_and(|v| !v.is_empty()),
            });
            if let Some(salt_bytes) = salt.as_ref().filter(|s| !s.is_empty()) {
                methods["password_revision"] =
                    Value::String(hex::encode(Sha256::digest(salt_bytes)));
            }

            let mut result = json!({
                "id": net_id,
                "name": net_name,
                "members": members,
                "methods": methods,
            });

            if include_ssh {
                expire_ssh(db, now).map_err(map_sqlite_error)?;
                result["ssh_key_requests"] = Value::Bool(true);

                let mut req_stmt = db
                    .prepare(
                        "SELECT r.id, sender.node, target.node, r.state,
                                r.requested_at, r.public_key, r.grant, r.expires_at
                         FROM ssh_requests r
                         JOIN members sender ON sender.session=r.requester
                         JOIN members target ON target.session=r.recipient
                         WHERE (r.requester=?1 OR r.recipient=?1)
                           AND sender.removing=0 AND target.removing=0
                         ORDER BY r.requested_at DESC, r.rowid DESC",
                    )
                    .map_err(map_sqlite_error)?;
                let req_rows: Vec<SshSummaryRow> = req_stmt
                    .query_map(params![key], |row| {
                        Ok(SshSummaryRow {
                            id: row.get(0)?,
                            requester: row.get(1)?,
                            recipient: row.get(2)?,
                            state: row.get(3)?,
                            occurred_at: row.get(4)?,
                            public_key: row.get(5)?,
                            grant: row.get(6)?,
                            expires_at: row.get(7)?,
                        })
                    })
                    .map_err(map_sqlite_error)?
                    .collect::<rusqlite::Result<_>>()
                    .map_err(map_sqlite_error)?;
                drop(req_stmt);
                let mut ssh_requests = Vec::with_capacity(req_rows.len());
                for row in &req_rows {
                    ssh_requests.push(ssh_summary_json(row)?);
                }
                result["ssh_requests"] = Value::Array(ssh_requests);

                let mut hist_stmt = db
                    .prepare(
                        "SELECT h.id, sender.node, target.node, h.state, h.occurred_at
                         FROM ssh_history h
                         JOIN members sender ON sender.session=h.requester
                         JOIN members target ON target.session=h.recipient
                         WHERE h.requester=?1 OR h.recipient=?1
                         ORDER BY h.occurred_at DESC, h.rowid DESC LIMIT 100",
                    )
                    .map_err(map_sqlite_error)?;
                let ssh_history: Vec<Value> = hist_stmt
                    .query_map(params![key], |row| {
                        Ok(json!({
                            "id": row.get::<_, String>(0)?,
                            "requester": row.get::<_, String>(1)?,
                            "recipient": row.get::<_, String>(2)?,
                            "state": row.get::<_, String>(3)?,
                            "occurred_at": row.get::<_, i64>(4)?,
                        }))
                    })
                    .map_err(map_sqlite_error)?
                    .collect::<rusqlite::Result<_>>()
                    .map_err(map_sqlite_error)?;
                drop(hist_stmt);
                result["ssh_history"] = Value::Array(ssh_history);
            }

            if let Some(known_rev) = avatar_revision {
                let rev = revision.unwrap_or_default();
                result["avatar_revision"] = Value::String(rev.clone());
                if let Some(blob) = avatar.as_ref().filter(|b| !b.is_empty()) {
                    if rev != known_rev {
                        result["avatar"] = Value::String(BASE64.encode(blob));
                    }
                }
            }

            Ok(result)
        })
        .await
    }

    pub async fn assign_owner(&self, network: &str, node: Option<&str>) -> Result<(), ApiError> {
        let network_owned = network.to_owned();
        let node_owned = node.unwrap_or_default().to_owned();
        self.transaction(move |db| {
            let current: Option<String> = db
                .query_row(
                    "SELECT node FROM members WHERE network=?1 AND role='owner'",
                    params![network_owned],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sqlite_error)?;
            if current.as_deref().is_some_and(|c| c != node_owned) {
                return Err(ApiError::conflict("Owner already assigned"));
            }
            let updated = db
                .execute(
                    "UPDATE members SET role='owner' WHERE network=?1 AND node=?2 AND removing=0",
                    params![network_owned, node_owned],
                )
                .map_err(map_sqlite_error)?;
            if updated == 0 {
                return Err(ApiError::not_found("Participant has no profile"));
            }
            Ok(())
        })
        .await
    }

    pub async fn share(&self, session: Option<&str>) -> Result<String, ApiError> {
        let key = digest(session)?;
        let now = self.now();
        self.transaction(move |db| {
            let group: Option<String> = db
                .query_row(
                    "SELECT network FROM members WHERE session=?1 AND removing=0",
                    params![key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sqlite_error)?;
            let Some(group) = group else {
                return Err(ApiError::forbidden("Invalid session"));
            };
            let enabled = db
                .query_row(
                    "SELECT 1 FROM networks WHERE id=?1 AND (link OR qr)",
                    params![group],
                    |_| Ok(()),
                )
                .optional()
                .map_err(map_sqlite_error)?
                .is_some();
            if !enabled {
                return Err(ApiError::forbidden("Invitations are disabled"));
            }
            Self::mint(db, &group, "share", now)
        })
        .await
    }

    pub async fn rename_member(
        &self,
        session: Option<&str>,
        node: Option<&str>,
        name: Option<&str>,
    ) -> Result<Value, ApiError> {
        let key = digest(session)?;
        let name = nickname(name)?;
        let Some(node_str) = node.filter(|n| is_hex(n, 10)) else {
            return Err(ApiError::bad_request("Invalid participant"));
        };
        let node_owned = node_str.to_owned();
        self.transaction(move |db| {
            let actor: Option<(String, String, String)> = db
                .query_row(
                    "SELECT session, network, role FROM members WHERE session=?1 AND removing=0",
                    params![key],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(map_sqlite_error)?;
            let Some((actor_session, actor_net, actor_role)) = actor else {
                return Err(ApiError::forbidden("Invalid session"));
            };
            let target: Option<(String, String)> = db
                .query_row(
                    "SELECT session, role FROM members WHERE network=?1 AND node=?2 AND removing=0",
                    params![actor_net, node_owned],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(map_sqlite_error)?;
            let Some((target_session, target_role)) = target else {
                return Err(ApiError::not_found("Unknown participant"));
            };
            let can_rename = actor_session == target_session
                || (actor_role == "owner" && target_role != "owner")
                || (actor_role == "admin" && target_role == "member");
            if !can_rename {
                return Err(ApiError::forbidden("Network management permission required"));
            }
            db.execute(
                "INSERT INTO aliases(session,nick) VALUES(?1,?2)
                 ON CONFLICT(session) DO UPDATE SET nick=excluded.nick",
                params![target_session, name],
            )
            .map_err(map_sqlite_error)?;
            Ok(json!({}))
        })
        .await
    }

    pub async fn login(
        &self,
        name: Option<&str>,
        password: Option<&str>,
    ) -> Result<String, ApiError> {
        let login_key = name_key(&network_name(name)?);
        let Some(password_str) = password else {
            return Err(ApiError::bad_request("Invalid network password"));
        };
        let password_owned = password_str.to_owned();
        let login_lookup = login_key.clone();
        let row: Option<(String, Vec<u8>, Vec<u8>)> = self
            .transaction(move |db| {
                db.query_row(
                    "SELECT id, salt, verifier FROM networks WHERE name_key=?1 AND salt IS NOT NULL",
                    params![login_lookup],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(map_sqlite_error)
            })
            .await?;

        let salt = row
            .as_ref()
            .map(|(_, s, _)| s.clone())
            .unwrap_or_else(|| vec![0u8; 16]);
        let computed = tokio::task::spawn_blocking(move || password_hash(&password_owned, &salt))
            .await
            .map_err(|_| ApiError::unavailable("Local service unavailable"))??;

        let Some((net_id, _, verifier)) = row else {
            return Err(ApiError::forbidden("Invalid network credentials"));
        };
        if computed.len() != verifier.len() || !bool::from(computed.ct_eq(&verifier)) {
            return Err(ApiError::forbidden("Invalid network credentials"));
        }

        let now = self.now();
        self.transaction(move |db| {
            let valid = db
                .query_row(
                    "SELECT 1 FROM networks WHERE name_key=?1 AND id=?2 AND verifier=?3",
                    params![login_key, net_id, computed],
                    |_| Ok(()),
                )
                .optional()
                .map_err(map_sqlite_error)?
                .is_some();
            if !valid {
                return Err(ApiError::forbidden("Invalid network credentials"));
            }
            Self::mint(db, &net_id, "password", now)
        })
        .await
    }

    pub async fn manage(
        &self,
        session: Option<&str>,
        action: Option<&str>,
        value: Option<&str>,
    ) -> Result<Value, ApiError> {
        let key = digest(session)?;
        let Some(action_str) = action else {
            return Err(ApiError::bad_request("Unsupported management action"));
        };
        let action_owned = action_str.to_owned();
        let value_owned = value.map(str::to_owned);

        // Verify management authorization before any CPU-intensive scrypt or zlib work.
        let auth_key = key.clone();
        self.transaction(move |db| {
            let role: Option<String> = db
                .query_row(
                    "SELECT role FROM members WHERE session=?1 AND removing=0",
                    params![auth_key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sqlite_error)?;
            if !matches!(role.as_deref(), Some("owner" | "admin")) {
                return Err(ApiError::forbidden("Network management permission required"));
            }
            Ok(())
        })
        .await?;

        // Precompute CPU-intensive scrypt or zlib validation outside SQLite write lock.
        let precomputed_password = if action_str == "password" {
            let Some(pw) = value else {
                return Err(ApiError::bad_request("Invalid network password"));
            };
            let pw_owned = pw.to_owned();
            let mut salt = vec![0u8; 16];
            OsRng.fill_bytes(&mut salt);
            let salt_clone = salt.clone();
            let verifier =
                tokio::task::spawn_blocking(move || password_hash(&pw_owned, &salt_clone))
                    .await
                    .map_err(|_| ApiError::unavailable("Local service unavailable"))??;
            Some((salt, verifier))
        } else {
            None
        };

        let precomputed_avatar = if action_str == "avatar" {
            let Some(raw) = value else {
                return Err(ApiError::bad_request("Invalid network avatar"));
            };
            if raw.len() > 1_410_000 {
                return Err(ApiError::bad_request("Invalid network avatar"));
            }
            let raw_owned = raw.to_owned();
            let (packed, rev) = tokio::task::spawn_blocking(move || -> Result<_, ApiError> {
                let packed = BASE64
                    .decode(raw_owned.as_bytes())
                    .map_err(|_| ApiError::bad_request("Invalid network avatar"))?;
                let mut decoder = ZlibDecoder::new(&packed[..]);
                let mut pixels = Vec::with_capacity(512 * 512 * 4 + 1);
                let limit = (512 * 512 * 4 + 1) as u64;
                let read = decoder
                    .by_ref()
                    .take(limit)
                    .read_to_end(&mut pixels)
                    .map_err(|_| ApiError::bad_request("Invalid network avatar"))?;
                if read != 512 * 512 * 4 {
                    return Err(ApiError::bad_request("Invalid network avatar"));
                }
                if decoder.total_in() as usize != packed.len() {
                    return Err(ApiError::bad_request("Invalid network avatar"));
                }
                let rev = hex::encode(Sha256::digest(&packed));
                Ok((packed, rev))
            })
            .await
            .map_err(|_| ApiError::unavailable("Local service unavailable"))??;
            Some((packed, rev))
        } else {
            None
        };

        let (remove_session, response) = self
            .transaction(move |db| {
                let actor: Option<(String, String, String, String)> = db
                    .query_row(
                        "SELECT session, network, node, role FROM members WHERE session=?1 AND removing=0",
                        params![key],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()
                    .map_err(map_sqlite_error)?;
                let Some((actor_session, group, actor_node, actor_role)) = actor else {
                    return Err(ApiError::forbidden("Network management permission required"));
                };
                if actor_role != "owner" && actor_role != "admin" {
                    return Err(ApiError::forbidden("Network management permission required"));
                }

                let mut remove_session: Option<String> = None;
                match action_owned.as_str() {
                    "name" => {
                        let name = network_name(value_owned.as_deref())?;
                        let nk = name_key(&name);
                        let res = db.execute(
                            "UPDATE networks SET name=?1, name_key=?2 WHERE id=?3",
                            params![name, nk, group],
                        );
                        if let Err(err) = res {
                            if let rusqlite::Error::SqliteFailure(sqlite_err, _) = &err {
                                if sqlite_err.code == rusqlite::ErrorCode::ConstraintViolation {
                                    return Err(ApiError::conflict("Network name already in use"));
                                }
                            }
                            return Err(map_sqlite_error(err));
                        }
                    }
                    "password" => {
                        let (salt, verifier) = precomputed_password.unwrap();
                        let rev = hex::encode(Sha256::digest(&salt));
                        db.execute(
                            "UPDATE networks SET salt=?1, verifier=?2 WHERE id=?3",
                            params![salt, verifier, group],
                        )
                        .map_err(map_sqlite_error)?;
                        db.execute(
                            "DELETE FROM tickets WHERE source='password' AND session IS NULL AND network=?1",
                            params![group],
                        )
                        .map_err(map_sqlite_error)?;
                        return Ok((None, json!({ "id": group, "password_revision": rev })));
                    }
                    "password-mode" if value_owned.as_deref() == Some("off") => {
                        db.execute(
                            "UPDATE networks SET salt=NULL, verifier=NULL WHERE id=?1",
                            params![group],
                        )
                        .map_err(map_sqlite_error)?;
                        db.execute(
                            "DELETE FROM tickets WHERE source='password' AND session IS NULL AND network=?1",
                            params![group],
                        )
                        .map_err(map_sqlite_error)?;
                    }
                    "link" | "qr"
                        if matches!(value_owned.as_deref(), Some("on") | Some("off")) =>
                    {
                        let flag = i64::from(value_owned.as_deref() == Some("on"));
                        let sql = if action_owned == "link" {
                            "UPDATE networks SET link=?1 WHERE id=?2"
                        } else {
                            "UPDATE networks SET qr=?1 WHERE id=?2"
                        };
                        db.execute(sql, params![flag, group])
                            .map_err(map_sqlite_error)?;
                        let any_share = db
                            .query_row(
                                "SELECT 1 FROM networks WHERE id=?1 AND (link OR qr)",
                                params![group],
                                |_| Ok(()),
                            )
                            .optional()
                            .map_err(map_sqlite_error)?
                            .is_some();
                        if !any_share {
                            db.execute(
                                "DELETE FROM tickets WHERE source='share' AND session IS NULL AND network=?1",
                                params![group],
                            )
                            .map_err(map_sqlite_error)?;
                        }
                    }
                    "avatar" => {
                        let (packed, rev) = precomputed_avatar.unwrap();
                        db.execute(
                            "UPDATE networks SET avatar=?1, revision=?2 WHERE id=?3",
                            params![packed, rev, group],
                        )
                        .map_err(map_sqlite_error)?;
                    }
                    "role" | "set-admin" | "set-member" | "transfer" | "remove" => {
                        let Some(target_node) = value_owned.as_deref().filter(|v| is_hex(v, 10))
                        else {
                            return Err(ApiError::bad_request("Invalid participant"));
                        };
                        let member: Option<(String, String, i64)> = db
                            .query_row(
                                "SELECT session, role, removing FROM members WHERE network=?1 AND node=?2",
                                params![group, target_node],
                                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                            )
                            .optional()
                            .map_err(map_sqlite_error)?;
                        let Some((member_session, member_role, removing)) = member else {
                            return Err(ApiError::not_found("Unknown participant"));
                        };
                        if target_node == actor_node || member_role == "owner" {
                            return Err(ApiError::forbidden("Owner permission required"));
                        }
                        if actor_role != "owner"
                            && (action_owned != "remove" || member_role != "member")
                        {
                            return Err(ApiError::forbidden("Owner permission required"));
                        }
                        if action_owned == "remove" {
                            db.execute(
                                "UPDATE members SET removing=1 WHERE session=?1",
                                params![member_session],
                            )
                            .map_err(map_sqlite_error)?;
                            remove_session = Some(member_session);
                        } else {
                            if removing != 0 {
                                return Err(ApiError::forbidden("Membership revoked"));
                            }
                            if action_owned == "transfer" {
                                db.execute(
                                    "UPDATE members SET role='member' WHERE session=?1",
                                    params![actor_session],
                                )
                                .map_err(map_sqlite_error)?;
                            }
                            let next_role = match action_owned.as_str() {
                                "role" => {
                                    if member_role == "admin" {
                                        "member"
                                    } else {
                                        "admin"
                                    }
                                }
                                "transfer" => "owner",
                                "set-admin" => "admin",
                                "set-member" => "member",
                                _ => unreachable!(),
                            };
                            db.execute(
                                "UPDATE members SET role=?1 WHERE session=?2",
                                params![next_role, member_session],
                            )
                            .map_err(map_sqlite_error)?;
                        }
                    }
                    _ => return Err(ApiError::bad_request("Unsupported management action")),
                }
                Ok((remove_session, json!({ "id": group })))
            })
            .await?;

        if let Some(session_key) = remove_session {
            self.remove_key(&session_key).await?;
        }
        Ok(response)
    }
}

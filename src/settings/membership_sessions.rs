use super::password;
use serde_json::{Map, Value};
use std::{collections::BTreeMap, io};

#[derive(Default)]
pub(super) struct Sessions(BTreeMap<(&'static str, String), (String, String)>);

const SECTIONS: [&str; 2] = ["live", "pending"];
const KEYED_MAPS: [&str; 4] = [
    "live",
    "pending",
    "network_settings",
    "saved_passwords",
];
const KEYED_ARRAYS: [&str; 2] = ["rooms", "read_ssh_notices"];

fn memberships<'a>(
    prefs: &'a mut Value,
    section: &str,
) -> impl Iterator<Item = (&'a String, &'a mut Value)> {
    prefs
        .get_mut(section)
        .and_then(Value::as_object_mut)
        .into_iter()
        .flat_map(Map::iter_mut)
}

fn canonical_room_key(url: &str) -> String {
    match url.strip_prefix("uplink://") {
        Some(rest) => format!("langate://{rest}"),
        None => url.to_owned(),
    }
}

pub(super) fn has_legacy_room_keys(prefs: &Value) -> bool {
    let array_legacy = KEYED_ARRAYS.iter().any(|section| {
        prefs[*section].as_array().is_some_and(|arr| {
            arr.iter()
                .any(|v| v.as_str().is_some_and(|s| s.starts_with("uplink://")))
        })
    });
    if array_legacy {
        return true;
    }
    KEYED_MAPS.iter().any(|section| {
        prefs[*section]
            .as_object()
            .is_some_and(|map| map.keys().any(|k| k.starts_with("uplink://")))
    })
}

pub(super) fn migrate_legacy_room_keys(prefs: &mut Value) {
    for section in KEYED_ARRAYS {
        if let Some(items) = prefs.get_mut(section).and_then(Value::as_array_mut) {
            let mut seen = std::collections::BTreeSet::new();
            let mut rewritten = Vec::with_capacity(items.len());
            for entry in items.iter() {
                if let Some(s) = entry.as_str() {
                    let next = canonical_room_key(s);
                    if seen.insert(next.clone()) {
                        rewritten.push(Value::String(next));
                    }
                } else {
                    rewritten.push(entry.clone());
                }
            }
            *items = rewritten;
        }
    }
    for section in KEYED_MAPS {
        let Some(map) = prefs.get_mut(section).and_then(Value::as_object_mut) else {
            continue;
        };
        let legacy_keys: Vec<String> = map
            .keys()
            .filter(|k| k.starts_with("uplink://"))
            .cloned()
            .collect();
        for old_key in legacy_keys {
            let new_key = canonical_room_key(&old_key);
            let Some(mut val) = map.remove(&old_key) else {
                continue;
            };
            if section == "saved_passwords"
                && let Some(sealed) = val.get("sealed").and_then(Value::as_str)
                && let Ok(plain) = password::unprotect(&old_key, sealed)
                && let Ok(resealed) = password::protect(&new_key, &plain)
            {
                val["sealed"] = Value::String(resealed);
            }
            map.entry(new_key).or_insert(val);
        }
    }
    if let Some(vps_map) = prefs.get_mut("vps_access").and_then(Value::as_object_mut) {
        for (host, val) in vps_map.iter_mut() {
            let Some(sealed) = val.as_str() else {
                continue;
            };
            let new_ctx = format!("langate:vps-access:{}", host.to_ascii_lowercase());
            if password::unprotect(&new_ctx, sealed).is_ok() {
                continue;
            }
            let old_ctx = format!("uplink:vps-access:{}", host.to_ascii_lowercase());
            if let Ok(plain) = password::unprotect(&old_ctx, sealed)
                && let Ok(resealed) = password::protect(&new_ctx, &plain)
            {
                *val = Value::String(resealed);
            }
        }
    }
}

pub(super) fn needs_migration(prefs: &Value) -> bool {
    if has_legacy_room_keys(prefs) {
        return true;
    }
    SECTIONS.iter().any(|section| {
        prefs[*section].as_object().is_some_and(|rooms| {
            rooms.values().any(|room| {
                room["session"].is_object()
                    || room["session"].as_str().is_some_and(|s| !s.is_empty())
            })
        })
    })
}

fn decrypt_session_token(key: &str, encoded: &str) -> io::Result<(String, bool)> {
    let primary_ctx = format!("langate-membership:{key}");
    if !key.starts_with("uplink://")
        && let Ok(token) = password::unprotect(&primary_ctx, encoded)
    {
        return Ok((token, true));
    }
    if let Ok(token) = password::unprotect(&format!("uplink-membership:{key}"), encoded) {
        return Ok((token, false));
    }
    if let Some(rest) = key.strip_prefix("langate://")
        && let Ok(token) = password::unprotect(&format!("uplink-membership:uplink://{rest}"), encoded)
    {
        return Ok((token, false));
    }
    Err(io::Error::from(io::ErrorKind::InvalidData))
}

impl Sessions {
    pub(super) fn decrypt(prefs: &mut Value) -> io::Result<Self> {
        let mut sessions = Self::default();
        for section in SECTIONS {
            for (key, room) in memberships(prefs, section) {
                let Some(room) = room.as_object_mut() else {
                    continue;
                };
                let sealed = room.remove("session_dpapi");
                let session = &room.get("session").unwrap_or(&Value::Null);
                let encoded = match session {
                    Value::Object(envelope) => envelope
                        .get("dpapi")
                        .and_then(Value::as_str)
                        .ok_or(io::ErrorKind::InvalidData)?,
                    Value::String(token) if token.is_empty() && sealed.is_some() => sealed
                        .as_ref()
                        .and_then(Value::as_str)
                        .ok_or(io::ErrorKind::InvalidData)?,
                    _ => continue,
                };
                let (token, is_primary) = decrypt_session_token(key, encoded)?;
                if is_primary {
                    sessions
                        .0
                        .insert((section, key.clone()), (token.clone(), encoded.into()));
                }
                room.insert("session".into(), Value::String(token));
            }
        }
        Ok(sessions)
    }

    pub(super) fn encrypt(mut self, prefs: &mut Value) -> io::Result<()> {
        for section in SECTIONS {
            for (key, room) in memberships(prefs, section) {
                let Some(token) = room["session"].as_str().filter(|s| !s.is_empty()) else {
                    continue;
                };
                let sealed = match self.0.remove(&(section, key.clone())) {
                    Some((previous, sealed)) if previous == token => sealed,
                    _ => password::protect(&format!("langate-membership:{key}"), token)?,
                };
                // Старый клиент читает строковое поле, но не получает токен или его шифротекст.
                room["session"] = "".into();
                room["session_dpapi"] = sealed.into();
            }
        }
        Ok(())
    }
}

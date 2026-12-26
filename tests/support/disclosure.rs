//! Shared probes for the actual CLI, MCP, collector and workspace output paths. A shared copy hides the values of the
//! user's tables and shows every name, since a reader needs the names to find what is at fault.
//!
//! The markers are ASCII so every six-byte window is also a six-character window, even after the engine folds an
//! identifier.

use serde_json::Value;
use std::collections::BTreeSet;

/// Values from a table or a statement, which no shared output may hold.
pub const VALUE: &str = "ZzqVal9mX4qR";
pub const HEX: &str = "F00DCAFEBABE1234";
pub const TAG: &str = "Zzq7PTag6dLx";
/// A password that a client reports as part of its own name.
pub const PASSWORD: &str = "ZzqPw5hT2kWd";

/// The hash that a server makes of the key of a locked row, without a secret. Whoever tries keys until one fits, knows it.
pub const KEY_HASH: &str = "8194443284a0";

/// Names, which every shared output that has them shows.
pub const DATABASE: &str = "QqDbName7kLp2";
pub const LEAD: &str = "QqLeadQual8n";
pub const SERVER: &str = "QqSrvQual3mT";
pub const LOGIN: &str = "QqLogin4nBx8";
pub const TENANT: &str = "QqTenant5cVy";
pub const HOST: &str = "qqhost6dwz2.zzq";
pub const SOURCE: &str = "QqSrxN4a7YpL";
pub const COLLECTOR: &str = "QqCltr8mN6rP";
pub const COLUMN: &str = "zzqcolaa91qw";
pub const TABLE: &str = "zzqtblbb82er";
pub const SCHEMA: &str = "zzqschcc73ty";
pub const APPLICATION: &str = "QqAppl9sKw3t";
pub const SESSION: &str = "7713406";
/// A node's ID and a role's number, as a statement source names them.
pub const NODE: &str = "9e7c41d05ab2f3868bd1c06e4f27a935";
pub const ROLE: &str = "3987654321";

/// What an application reports that gives its whole connection string as its name, and what a reader sees of it.
pub fn reported_client() -> String {
    format!("Server=tcp:zz;App={APPLICATION};Pwd={PASSWORD}")
}
/// That name as a record has it that was stored before a client's name was cleaned as it is read.
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub fn stored_client() -> culprit_model::ClientName {
    serde_json::from_value(reported_client().into()).unwrap()
}
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub const SHOWN_CLIENT: &str = "Server=tcp:zz;App=QqAppl9sKw3t;Pwd=…";

/// A row that somebody has locked. The numbers of its database and its object are names.
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub const LOCKED_ROW: &str = "KEY: 5:72057594043432960";
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub fn locked_row() -> culprit_model::wait_resources::ObservedWaitResource {
    use culprit_model::wait_resources::{ObservedWaitResource, VALUE_HASH, WaitResourceKind};
    let native = culprit_model::NativeIdentity::new(LOCKED_ROW).qualified(VALUE_HASH, KEY_HASH);
    ObservedWaitResource { kind: WaitResourceKind::DataLock, native }
}

pub fn planted_sql() -> String {
    format!(
        "SELECT {COLUMN} FROM {SERVER}.{LEAD}.{SCHEMA}.{TABLE} WHERE {COLUMN} = '{VALUE}' \
         AND n = N'{VALUE}' AND e = E'{VALUE}' AND d = ${TAG}${VALUE}${TAG}$ \
         AND h = 0x{HEX} /* {VALUE} */ -- {VALUE}\n# {VALUE}\nAND u = 'é{VALUE}' AND open = '{VALUE}"
    )
}

pub fn window<'a>(output: &str, marker: &'a str) -> Option<&'a str> {
    window_of(output, marker, 6)
}

fn window_of<'a>(output: &str, marker: &'a str, length: usize) -> Option<&'a str> {
    (length..=marker.len()).map(|end| &marker[end - length..end]).find(|part| output.contains(part))
}

/// Random IDs (32 characters) and SHA-256 digests (64) are hex as well, so six characters of the hex marker turn up in
/// one of them by chance. Twelve don't, so a word shaped exactly like an ID or a digest needs that many.
fn hex_window<'a>(folded: &str, marker: &'a str) -> Option<&'a str> {
    folded.split(|c: char| !c.is_ascii_alphanumeric()).find_map(|word| {
        let random = matches!(word.len(), 32 | 64) && word.bytes().all(|byte| byte.is_ascii_hexdigit());
        window_of(word, marker, if random { 12 } else { 6 })
    })
}

/// Strip only complete, separately delimited names. Removing a marker unconditionally would hide a name joined
/// to the preceding identifier, as well as a cut name in the same document as a complete one.
fn cut_name(output: &str, name: &str) -> Option<String> {
    let identifier = |c: char| c.is_alphanumeric() || c == '_';
    let mut rest = output;
    for (at, _) in output.match_indices(name) {
        let before = &output[..at];
        let after = &output[at + name.len()..];
        if before.ends_with(identifier) || after.starts_with(identifier) {
            return Some(format!("joined identifier {name}"));
        }
        let preceding = &rest[..rest.len() - after.len() - name.len()];
        if let Some(part) = window(preceding, name) {
            return Some(format!("cut identifier {name} at {part}"));
        }
        rest = after;
    }
    window(rest, name).map(|part| format!("cut identifier {name} at {part}"))
}

/// The value that `output` leaks, or a name that is cut or joined to another one.
pub fn violation(output: &str) -> Option<String> {
    let folded = output.to_ascii_lowercase();
    if let Some(part) = hex_window(&folded, &HEX.to_ascii_lowercase()) {
        return Some(format!("private marker {HEX} at {part}"));
    }
    for marker in [VALUE, TAG, PASSWORD] {
        if let Some(part) = window(&folded, &marker.to_ascii_lowercase()) {
            return Some(format!("private marker {marker} at {part}"));
        }
    }
    if folded.contains(KEY_HASH) {
        return Some(format!("the hash of a row's key {KEY_HASH}"));
    }
    [COLUMN, TABLE, SCHEMA].into_iter().find_map(|name| cut_name(&folded, name))
}

/// The digests of rows, of captures and of texts with their values. An original can have a value that an answer leaves
/// out, and its digest would confirm a guess of it, so only somebody with the originals gets one. They are looked for by
/// themselves and not by the name of a field, so one that gets into an answer under another name is found too.
#[derive(Default)]
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub struct OriginalDigests(BTreeSet<String>);

#[allow(dead_code, reason = "Not every package that shares this file uses it")]
impl OriginalDigests {
    /// Adds the digest that whoever tries values would make of an original.
    pub fn of(mut self, original: &[u8]) -> Self {
        self.0.insert(culprit_model::plan::digest(original));
        self
    }

    /// Adds the digest that a store has of an original.
    pub fn known(mut self, digest: &str) -> Self {
        self.0.insert(digest.to_owned());
        self
    }

    /// Adds every digest that `record` has for a store and withholds from a reader without the originals.
    pub fn withheld_in(mut self, record: &impl serde::Serialize) -> Self {
        let shown = culprit_model::advice_sql::for_any_reader(|| serde_json::to_value(record)).unwrap();
        self.add(&serde_json::to_value(record).unwrap(), &shown);
        self
    }

    fn add(&mut self, stored: &Value, shown: &Value) {
        match (stored, shown) {
            (Value::Object(stored), Value::Object(shown)) => {
                stored.iter().for_each(|(name, value)| self.add(value, &shown[name]));
            }
            (Value::Array(stored), Value::Array(shown)) => {
                stored.iter().zip(shown).for_each(|(stored, shown)| self.add(stored, shown));
            }
            (Value::String(digest), Value::String(shown)) if shown == "withheld" => {
                self.0.insert(digest.clone());
            }
            _ => {}
        }
    }

    /// Takes out an ID that every reader may have, because it only names something. Whoever calls this shows that.
    pub fn but_not(mut self, name: &str) -> Self {
        self.0.remove(name);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// One of them that `output` has.
    pub fn shown_in(&self, output: &str) -> Option<&str> {
        self.0.iter().map(String::as_str).find(|digest| output.contains(digest))
    }
}

/// The names that `output` should show and doesn't.
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub fn hidden_names(output: &str, names: &[&'static str]) -> Vec<&'static str> {
    names.iter().copied().filter(|name| !output.contains(name)).collect()
}

/// Puts a password into every text of `record` that takes one, and into its empty fields. The fields come from the
/// record itself, so a new one is planted without being named here. A statement holds the password as a comment. The
/// record refuses it where only fixed words, times or IDs fit. Every list is cut to two rows.
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub fn plant_passwords(record: &mut Value, takes: impl Fn(&Value) -> bool) {
    let fields: Vec<_> = fields_with("", record).into_iter().collect();
    plant_into(&fields, record, &takes);
}

/// Plants all `fields` at once and, where the record refuses that, each half of them.
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub fn plant_into(fields: &[String], record: &mut Value, takes: &dyn Fn(&Value) -> bool) {
    let before = record.clone();
    each_text("", record, &mut |at, text| {
        if fields.iter().any(|field| field == at) {
            *text = format!("{} -- Pwd={PASSWORD}", text.as_str().unwrap_or_default()).into();
        }
    });
    renew_digests(record);
    if !takes(record) {
        *record = before;
        if fields.len() > 1 {
            let (first, second) = fields.split_at(fields.len() / 2);
            plant_into(first, record, takes);
            plant_into(second, record, takes);
        }
    }
}

/// The fields of `record` whose text holds `part`. The rows of a list count as one field.
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub fn fields_with(part: &str, record: &Value) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    each_text("", &mut record.clone(), &mut |field, text| {
        if field.contains(part) || text.as_str().is_some_and(|text| text.contains(part)) {
            found.insert(field.to_owned());
        }
    });
    found
}

/// The fields of `record` that hold a text.
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub fn filled(record: &Value) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    each_text("", &mut record.clone(), &mut |field, text| {
        if text.as_str().is_some_and(|text| !text.is_empty()) {
            found.insert(field.to_owned());
        }
    });
    found
}

/// Calls `visit` with each text and each empty field of `record`, except the times.
fn each_text(path: &str, record: &mut Value, visit: &mut dyn FnMut(&str, &mut Value)) {
    match record {
        Value::Object(fields) => {
            fields.iter_mut().for_each(|(name, field)| each_text(&format!("{path}.{name}"), field, visit));
        }
        Value::Array(rows) => {
            rows.truncate(2);
            rows.iter_mut().for_each(|row| each_text(&format!("{path}[]"), row, visit));
        }
        Value::String(text) if culprit_model::UtcInstant::parse(text).is_ok() => {}
        Value::String(_) | Value::Null => visit(path, record),
        Value::Bool(_) | Value::Number(_) => {}
    }
}

/// A stored statement or plan has a digest of its text.
fn renew_digests(record: &mut Value) {
    match record {
        Value::Object(fields) => {
            if let (Some(text), true) = (fields.get("text").and_then(Value::as_str), fields.contains_key("sha256")) {
                let digest = culprit_model::Digest::sha256(text.as_bytes());
                fields.insert("sha256".into(), serde_json::to_value(digest).unwrap());
            }
            fields.values_mut().for_each(renew_digests);
        }
        Value::Array(rows) => rows.iter_mut().for_each(renew_digests),
        _ => {}
    }
}

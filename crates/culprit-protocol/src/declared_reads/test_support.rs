//! What the tests of every engine ask a read of its table. So a new read needs no test for any of this.
use super::{OnStandby, RowsOfReads};
use crate::{DefinitionFields, activity::ACTIVITY_TEXTS};
use culprit_model::{
    Error, ErrorCode, SourceState, StateSourceCoverage, error::SourceRefusal, plan::DefinitionPayload,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Debug,
};

#[ts_rs::writer]
pub mod contracts;
mod decides;
pub use decides::Decisions;

/// Every text of a customer in a recording has this value in it. The tests look for it where it must no longer be.
pub const CUSTOMER_VALUE: &str = "value of a customer";

/// A row of any form, as the host has it in its capture.
pub struct PlayedRow<'a, Record> {
    /// The archive finds the row again by it.
    pub key: String,
    pub record: &'a Record,
    pub is_valid: bool,
    /// Whether the archive takes the row.
    pub is_kept: bool,
    /// What an export and every report have of it. `None` if it can't be exported.
    pub exported: Option<Record>,
}

/// What a server said to a read, as far as a copy of its database has to say the same.
#[derive(Debug)]
pub struct Answered {
    sources: Vec<SaidSource>,
    rows: Vec<Value>,
}

#[derive(Debug)]
struct SaidSource {
    source: String,
    state: SourceState,
    error_code: Option<ErrorCode>,
    /// The rows are there, and it says what the server hides about itself.
    is_unplaced: bool,
    /// It lacks something, and nobody who reads it learns why.
    is_silent: bool,
}

impl SaidSource {
    fn new(source: &StateSourceCoverage) -> Self {
        let StateSourceCoverage { source: name, state, error_code, unplaced, .. } = source;
        let is_silent = source.lacks_rows_without_a_reason();
        Self {
            source: name.clone(),
            state: *state,
            error_code: *error_code,
            is_unplaced: unplaced.is_some(),
            is_silent,
        }
    }

    fn says_as_much_as(&self, other: &Self) -> bool {
        let has_read = matches!(other.state, SourceState::Collected | SourceState::Empty | SourceState::Partial);
        self.source == other.source
            && self.error_code == other.error_code
            && (self.state == other.state || self.is_unplaced && has_read)
    }
}

impl Answered {
    pub fn new<'a>(sources: impl IntoIterator<Item = &'a StateSourceCoverage>, rows: &[impl Serialize]) -> Self {
        let rows = rows.iter().map(|row| serde_json::to_value(row).unwrap()).collect();
        Self { sources: sources.into_iter().map(SaidSource::new).collect(), rows }
    }

    /// A value can be another one, because a row says which server it is from.
    fn says_as_much_as(&self, other: &Self) -> bool {
        self.sources.len() == other.sources.len()
            && self.sources.iter().zip(&other.sources).all(|(here, there)| here.says_as_much_as(there))
            && self.rows.len() == other.rows.len()
            && self.rows.iter().zip(&other.rows).all(|(here, there)| fills(here, there))
    }
}

/// Whether `here` has a value at each place where `there` has one.
fn fills(here: &Value, there: &Value) -> bool {
    match (here, there) {
        (_, Value::Null) => true,
        (Value::Object(here), Value::Object(there)) => {
            there.iter().all(|(name, value)| fills(here.get(name).unwrap_or(&Value::Null), value))
        }
        (Value::Array(here), Value::Array(there)) => {
            here.len() == there.len() && here.iter().zip(there).all(|(here, there)| fills(here, there))
        }
        (here, there) => std::mem::discriminant(here) == std::mem::discriminant(there),
    }
}

/// Follows the rows of one read through all of its recordings.
#[derive(Default)]
pub struct Promises {
    /// The places that a row declares for a text of the customer.
    masked: BTreeSet<&'static str>,
    /// Those of them where a recording has one.
    filled: BTreeSet<&'static str>,
    pub broken: Vec<String>,
}

impl Promises {
    /// What holds for the rows of every read, also for those in the form that every engine has. `most` is how many rows the
    /// read can have at most.
    pub fn capture<Record: Serialize + DeserializeOwned>(
        &mut self,
        on: &str,
        rows: Result<&[PlayedRow<'_, Record>], &Error>,
        most: u32,
    ) {
        let mut broken = |what: String| self.broken.push(format!("{on}: {what}"));
        let rows = match rows {
            Ok(rows) => rows,
            Err(error) => return broken(format!("its example can't be read: {error:?}")),
        };
        if rows.len() < most.min(2) as usize {
            broken(format!("its example has to show how two rows differ, and has {}", rows.len()));
        }
        let mut keys = BTreeSet::new();
        for row in rows {
            if !keys.insert(&row.key) {
                broken(format!("two rows have the key {:?}", row.key));
            }
            if !row.is_valid {
                broken("its own row is invalid".into());
            }
            if !row.is_kept {
                broken("the archive refuses its own row".into());
            }
            let saved = serde_json::to_value(row.record).unwrap();
            let again = serde_json::from_value::<Record>(saved.clone());
            if !again.is_ok_and(|again| serde_json::to_value(again).unwrap() == saved) {
                broken("a saved row comes back as another one".into());
            }
            match row.exported.as_ref().map(|exported| serde_json::to_string(exported).unwrap()) {
                None => broken("its row can't be exported".into()),
                Some(shown) if shown.contains(CUSTOMER_VALUE) => {
                    broken(format!("an exported row shows a customer's value: {shown}"));
                }
                Some(_) => {}
            }
        }
    }

    /// The declaration says what a copy of the database that nobody can write to answers.
    pub fn on_standby(
        &mut self,
        on: &str,
        declared: OnStandby,
        primary: Result<&Answered, &Error>,
        copy: Result<&Answered, &Error>,
    ) {
        for said in [primary, copy].into_iter().flatten() {
            let silent = said.sources.iter().filter(|source| source.is_silent);
            self.broken.extend(silent.map(|said| {
                format!(
                    "{on}: {} lacks something and doesn't say why. Give it a `SourcePart` with the reason.",
                    said.source
                )
            }));
        }
        let keeps = match (declared, primary, copy) {
            (OnStandby::Answers, Ok(primary), Ok(copy)) => copy.says_as_much_as(primary),
            (OnStandby::WithoutAPart(_), Ok(primary), Ok(copy)) => !copy.says_as_much_as(primary),
            // Nobody here has it, and both give the same reason.
            (_, Err(here), Err(there)) => here.message == there.message,
            (OnStandby::Nothing(words), Ok(_), Err(refused)) => {
                let refusal = refused.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref());
                refusal == Some(&SourceRefusal::only_on_primary(words))
            }
            _ => false,
        };
        if !keeps {
            self.broken.push(format!(
                "{on} declares for a copy that only can be read: {declared:?}. It says {copy:?}, and its primary {primary:?}"
            ));
        }
    }

    /// The declaration of a read names each statement that it can send, and no other one.
    pub fn statements<Sql: Ord + Debug>(&mut self, read: &str, declared: &BTreeSet<Sql>, sent: &BTreeSet<Sql>) {
        let sends =
            sent.difference(declared).map(|sql| format!("{read} sends a statement that it doesn't declare: {sql:?}"));
        self.broken.extend(sends);
        let keeps =
            declared.difference(sent).map(|sql| format!("{read} declares a statement that it never sends: {sql:?}"));
        self.broken.extend(keeps);
    }

    /// `recorded` are the texts that the host finds in the row, and `mask` is what it does with a row before anybody else
    /// gets it.
    pub fn keeps<Facts: RowsOfReads + Serialize + DeserializeOwned>(
        &mut self,
        on: &str,
        key: &str,
        fact: &Facts,
        recorded: DefinitionFields<'_, '_>,
        mask: impl FnOnce(&mut Facts),
    ) {
        let mut broken = |what: String| self.broken.push(format!("{on}: {what}"));
        let Some(row) = fact.read_row() else { return broken("the table doesn't have its row".into()) };
        if !row.is_valid_row() {
            broken("its own row is invalid".into());
        }
        if row.row_key().ok().as_deref() != Some(key) {
            broken(format!("the row says that its key is {:?}, and the capture says {key:?}", row.row_key().ok()));
        }
        let saved = serde_json::to_value(fact).unwrap();
        let texts = texts_in(&saved["data"]);
        let declared: BTreeSet<_> = recorded.into_references().into_iter().map(|at| at.pointer.to_string()).collect();
        if !declared.iter().eq(texts.keys()) {
            broken(format!("the row declares its texts at {declared:?}, and has them at {:?}", texts.keys()));
        }
        let (places, asked) = (row.places(), row.asked_places());
        for at in texts.keys().filter(|at| !places.iter().any(|place| is_at(place, at))) {
            broken(format!("the row has a text at {at}, and its read declares none there"));
        }
        for place in places.iter().filter(|place| !asked.contains(place)) {
            self.masked.insert(place);
            if texts.iter().any(|(at, text)| is_at(place, at) && text["state"] == "available") {
                self.filled.insert(place);
            }
        }
        // The decoder can have masked a text already. So each mask gets one that nobody has masked.
        let mut raw = saved.clone();
        let unmasked = DefinitionPayload::from_redacted_text(format!("'{CUSTOMER_VALUE}'"));
        for at in texts.iter().filter(|(_, text)| text["state"] == "available").map(|(at, _)| at) {
            *raw.pointer_mut(&format!("/data{at}")).unwrap() = serde_json::to_value(&unmasked).unwrap();
        }
        let mut shown: Facts = match serde_json::from_value(raw) {
            Ok(shown) => shown,
            Err(error) => return broken(format!("a saved row can't be read again: {error}")),
        };
        mask(&mut shown);
        let shown = serde_json::to_string(&shown).unwrap();
        if shown.contains(CUSTOMER_VALUE) {
            broken(format!("a masked row still shows a customer's value: {shown}"));
        }
    }

    /// Everything that is wrong with the read, once all of its recordings were played.
    pub fn finish(mut self, read: &str) -> Vec<String> {
        for place in self.masked.difference(&self.filled) {
            self.broken.push(format!("{read} masks {place}, and no recording has a text there"));
        }
        self.broken
    }
}

/// Whether the declared place is this one. [`NestedTexts`](super::NestedTexts) says what the stars in it are.
pub fn is_at(place: &str, pointer: &str) -> bool {
    let mut found = pointer.split('/').skip(1);
    for part in place.split('/') {
        if part == "**" {
            return ACTIVITY_TEXTS.contains(&found.collect::<Vec<_>>().join("/").as_str());
        }
        let fits = |at: &str| part == at || part == "*" && at.bytes().all(|digit| digit.is_ascii_digit());
        if !found.next().is_some_and(fits) {
            return false;
        }
    }
    found.next().is_none()
}

/// Every text of the customer in the saved row. Each one says in its state whether it's there.
pub fn texts_in(row: &Value) -> BTreeMap<String, &Value> {
    fn walk<'a>(value: &'a Value, at: String, found: &mut BTreeMap<String, &'a Value>) {
        match value {
            Value::Object(fields) => {
                let available = fields.contains_key("sha256") && fields.contains_key("redaction_version");
                let unavailable = fields.len() == 2
                    && fields.get("state").is_some_and(|state| state == "unavailable")
                    && fields.contains_key("reason");
                if available || unavailable {
                    found.insert(at.clone(), value);
                }
                for (name, value) in fields {
                    walk(value, format!("{at}/{name}"), found);
                }
            }
            Value::Array(values) => {
                for (position, value) in values.iter().enumerate() {
                    walk(value, format!("{at}/{position}"), found);
                }
            }
            _ => {}
        }
    }
    let mut found = BTreeMap::new();
    walk(row, String::new(), &mut found);
    found
}

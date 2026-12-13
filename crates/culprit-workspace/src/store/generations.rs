//! Derived authority for the separate, declarative connections file.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use culprit_model::{
    error::{Error, Result},
    plan::digest,
    valid_digest,
};
use culprit_protocol::SessionActionTarget;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use super::{StoredConnection, io_error};
use crate::private_fs;

const FORMAT_VERSION: u32 = 1;
const MAX_GENERATIONS_BYTES: u64 = 4 * 1024 * 1024;

enum ReadState {
    Missing,
    Corrupt,
    Valid(State),
}

type Rows = BTreeMap<String, StoredConnection>;

pub(super) struct Generations {
    records: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    format_version: u32,
    high_water: u64,
    declaration: String,
    rows: BTreeMap<String, Entry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    content: String,
    generation: u64,
    nonce: String,
}

#[derive(Default)]
struct ObservedGenerations {
    current: BTreeSet<String>,
    revoked: BTreeSet<String>,
}

impl ObservedGenerations {
    fn observe(&mut self, rows: &Rows) {
        let next = rows.values().map(|row| row.generation.clone()).collect::<BTreeSet<_>>();
        self.revoked.extend(self.current.difference(&next).cloned());
        self.current = next;
    }
}

fn history() -> &'static Mutex<BTreeMap<PathBuf, ObservedGenerations>> {
    static HISTORY: OnceLock<Mutex<BTreeMap<PathBuf, ObservedGenerations>>> = OnceLock::new();
    HISTORY.get_or_init(Mutex::default)
}

impl Entry {
    fn token(&self) -> String {
        format!("{}-{:016x}", self.nonce, self.generation)
    }

    fn issue(content: String, generation: u64) -> Result<Self> {
        let mut bytes = [0; 16];
        SystemRandom::new().fill(&mut bytes).map_err(|_| SessionActionTarget::changed())?;
        let nonce = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Self { content, generation, nonce })
    }
}

impl Generations {
    pub(super) fn beside(connections: &Path) -> Self {
        let records = connections.with_extension("generations.json");
        let records = records
            .parent()
            .and_then(|parent| parent.canonicalize().ok())
            .zip(records.file_name())
            .map_or_else(|| records.clone(), |(parent, name)| parent.join(name));
        Self { records }
    }

    pub(super) fn retire(&self, generation: &str) -> Result<()> {
        history()
            .lock()
            .map_err(|_| SessionActionTarget::changed())?
            .entry(self.records.clone())
            .or_default()
            .revoked
            .insert(generation.into());
        Ok(())
    }

    pub(super) fn attach_unchanged(&self, rows: &mut Rows, declaration: &str) -> Result<bool> {
        let mut known = history().lock().map_err(|_| SessionActionTarget::changed())?;
        let observed = known.entry(self.records.clone()).or_default();
        let attached = match self.read_state()? {
            ReadState::Valid(state) => state.declaration == declaration && state.attach(rows),
            ReadState::Missing => rows.is_empty(),
            ReadState::Corrupt => false,
        };
        if !attached || rows.values().any(|row| observed.revoked.contains(&row.generation)) {
            return Ok(false);
        }
        observed.observe(rows);
        Ok(true)
    }

    /// Called only under the declaration writer lock. Explicit row writes advance their own
    /// generations even if their contents match. External rewrites preserve matching entries.
    pub(super) fn reconcile(&self, rows: &mut Rows, declaration: &str, written: &BTreeSet<&str>) -> Result<()> {
        #[cfg(test)]
        RECONCILE_ENTRIES.set(RECONCILE_ENTRIES.get() + 1);
        if written.is_empty() && self.attach_unchanged(rows, declaration)? {
            return Ok(());
        }
        let mut known = history().lock().map_err(|_| SessionActionTarget::changed())?;
        let observed = known.entry(self.records.clone()).or_default();
        let mut state = match self.read_state()? {
            ReadState::Valid(state) => state,
            ReadState::Missing | ReadState::Corrupt => State::fresh(),
        };
        state.declaration = declaration.into();
        let mut previous_rows = std::mem::take(&mut state.rows);
        for (alias, row) in rows.iter_mut() {
            let content = serde_json::to_vec(&(alias, &*row))
                .map(|bytes| digest(&bytes))
                .map_err(|error| Error::internal(error.to_string()))?;
            let entry = match previous_rows.remove(&row.id) {
                Some(entry)
                    if entry.content == content
                        && !written.contains(row.id.as_str())
                        && !observed.revoked.contains(&entry.token()) =>
                {
                    entry
                }
                _ => {
                    state.high_water = state.high_water.checked_add(1).ok_or_else(SessionActionTarget::changed)?;
                    Entry::issue(content, state.high_water)?
                }
            };
            row.generation = entry.token();
            state.rows.insert(row.id.clone(), entry);
        }
        let bytes = serde_json::to_vec(&state).map_err(|error| Error::internal(error.to_string()))?;
        private_fs::write_atomic(&self.records, &bytes).map_err(|error| io_error(&self.records, error))?;
        observed.observe(rows);
        Ok(())
    }

    fn read_state(&self) -> Result<ReadState> {
        fn generations_unreadable() -> Error {
            Error::invalid(culprit_model::t!("engine.store.generations_unreadable"))
        }

        let file = match private_fs::open_regular(&self.records) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(ReadState::Missing),
            Err(_) => return Err(generations_unreadable()),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = file.metadata().map_err(|_| generations_unreadable())?;
            // SAFETY: geteuid takes no arguments and performs no caller-controlled memory access.
            if meta.uid() != unsafe { libc::geteuid() } {
                return Err(generations_unreadable());
            }
        }
        let mut bytes = Vec::new();
        file.take(MAX_GENERATIONS_BYTES + 1).read_to_end(&mut bytes).map_err(|_| generations_unreadable())?;
        if bytes.len() as u64 > MAX_GENERATIONS_BYTES {
            return Err(generations_unreadable());
        }
        match serde_json::from_slice::<State>(&bytes) {
            Ok(state) if state.is_valid() => Ok(ReadState::Valid(state)),
            _ => Ok(ReadState::Corrupt),
        }
    }
}

impl State {
    fn fresh() -> Self {
        Self { format_version: FORMAT_VERSION, high_water: 0, declaration: String::new(), rows: BTreeMap::new() }
    }

    fn is_valid(&self) -> bool {
        let mut used = BTreeSet::new();
        self.format_version == FORMAT_VERSION
            && valid_digest(&self.declaration)
            && self.rows.values().all(|row| {
                valid_digest(&row.content)
                    && row.nonce.len() == 32
                    && row.nonce.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
                    && row.generation > 0
                    && row.generation <= self.high_water
                    && used.insert(row.generation)
            })
    }

    fn attach(&self, rows: &mut Rows) -> bool {
        if rows.len() != self.rows.len() || rows.values().any(|row| !self.rows.contains_key(&row.id)) {
            return false;
        }
        for row in rows.values_mut() {
            row.generation = self.rows[&row.id].token();
        }
        true
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static RECONCILE_ENTRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

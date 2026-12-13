//! Single-use connection selections scoped to one published preview.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
    time::{Duration, Instant},
};

use culprit_model::{
    Environment,
    error::{Error, Result},
    t,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::store::StoredConnection;

const MAX_ROWS: usize = 512;
// Encoded retained values. IDs have a fixed length and their number is capped by MAX_ROWS.
const MAX_ENCODED_VALUES_BYTES: usize = 2 * 1024 * 1024;
// Monotonic selection lifetime (awake time on macOS), enforced on next use.
const SELECTION_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// The desktop's choices for a row in its current import preview.
#[derive(Serialize, Deserialize, TS, Debug)]
#[serde(deny_unknown_fields)]
pub struct ImportSelection {
    pub candidate_id: String,
    pub alias: String,
    pub environment: Environment,
}

#[derive(Default)]
pub(crate) struct PendingPreview(Mutex<Option<Preview>>);

struct Preview {
    expires: Instant,
    rows: BTreeMap<String, StoredConnection>,
}

impl PendingPreview {
    pub(crate) fn publish<R>(
        &self,
        output: &mut [R],
        changed: fn() -> Error,
        mut issue: impl FnMut(&mut R, String) -> Option<StoredConnection>,
    ) -> Result<()> {
        let mut current = self.0.lock().map_err(|_| changed())?;
        *current = None;
        if output.len() > MAX_ROWS {
            return Err(too_large());
        }
        let mut rows = BTreeMap::new();
        let mut bytes = 0;
        let random = SystemRandom::new();
        for row in output {
            let mut nonce = [0; 16];
            random.fill(&mut nonce).map_err(|_| changed())?;
            let id = nonce.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
            if let Some(value) = issue(row, id.clone()) {
                bytes += serde_json::to_vec(&value).map_err(|_| changed())?.len();
                if bytes > MAX_ENCODED_VALUES_BYTES {
                    return Err(too_large());
                }
                if rows.insert(id, value).is_some() {
                    return Err(changed());
                }
            }
        }
        *current = Some(Preview { expires: Instant::now() + SELECTION_LIFETIME, rows });
        Ok(())
    }

    /// Keep publication and overlapping saves serialized. Retire the entire selection at commit.
    pub(crate) fn select<R>(
        &self,
        selections: &[ImportSelection],
        changed: fn() -> Error,
        save: impl FnOnce(Vec<(String, StoredConnection)>, &mut dyn FnMut()) -> Result<R>,
    ) -> Result<R> {
        if selections.is_empty() {
            return save(Vec::new(), &mut || {});
        }
        let mut current = self.0.lock().map_err(|_| changed())?;
        if current.as_ref().is_some_and(|preview| Instant::now() >= preview.expires) {
            *current = None;
        }
        let preview = current.as_mut().ok_or_else(changed)?;
        let mut seen = BTreeSet::new();
        let rows = selections
            .iter()
            .map(|choice| {
                let id = choice.candidate_id.as_str();
                if !seen.insert(id) {
                    return Err(changed());
                }
                let mut row = preview.rows.get(id).cloned().ok_or_else(changed)?;
                row.environment = choice.environment;
                Ok((choice.alias.clone(), row))
            })
            .collect::<Result<Vec<_>>>()?;
        save(rows, &mut || {
            for id in &seen {
                preview.rows.remove(*id);
            }
        })
    }

    pub(crate) fn is_active(&self) -> bool {
        let Ok(mut current) = self.0.lock() else { return false };
        if current.as_ref().is_some_and(|preview| Instant::now() >= preview.expires) {
            *current = None;
        }
        current.is_some()
    }

    #[cfg(test)]
    pub(crate) fn expire(&self) {
        self.0.lock().unwrap().as_mut().unwrap().expires = Instant::now();
    }
}

fn too_large() -> Error {
    Error::invalid(t!("engine.connection.preview_too_large"))
}

#[cfg(test)]
#[test]
fn export_types() {
    if let Some(dir) = std::env::var_os("TS_RS_EXPORT_DIR") {
        let config = ts_rs::Config::new().with_out_dir(dir);
        <ImportSelection as ts_rs::TS>::export(&config).unwrap();
    }
}

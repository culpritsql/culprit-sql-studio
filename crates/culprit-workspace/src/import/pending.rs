use std::sync::Mutex;

use culprit_model::{
    Environment,
    error::{Error, Result},
    t,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{ImportCandidate, PreparedImport, PreparedImportScan, SkippedImport};
use crate::{connection_preview::PendingPreview, store::StoredConnection};

/// The desktop's choices for a row in its current import preview.
#[derive(Serialize, Deserialize, TS, Debug)]
#[serde(deny_unknown_fields)]
pub struct ImportSelection {
    pub candidate_id: String,
    pub alias: String,
    pub environment: Environment,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum ImportRequest {
    Selection(ImportSelection),
    /// The desktop can still echo the original row while it moves to the selection DTO.
    Echo(Box<ImportCandidate>),
}

#[derive(Default)]
pub(crate) struct PendingImports {
    preview: PendingPreview<PendingImport>,
    skipped: Mutex<Vec<SkippedImport>>,
}

#[derive(Clone, Serialize)]
struct PendingImport {
    row: StoredConnection,
    echo: Vec<u8>,
}

impl PendingImports {
    pub(crate) fn publish_scan(&self, scan: PreparedImportScan) -> Result<Vec<ImportCandidate>> {
        self.skipped.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let published = self.publish(scan.candidates)?;
        *self.skipped.lock().unwrap_or_else(|e| e.into_inner()) = scan.skipped;
        Ok(published)
    }

    pub(crate) fn last_skipped(&self) -> Vec<SkippedImport> {
        if !self.preview.is_active() {
            self.skipped.lock().unwrap_or_else(|e| e.into_inner()).clear();
            return Vec::new();
        }
        self.skipped.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn publish(&self, mut candidates: Vec<PreparedImport>) -> Result<Vec<ImportCandidate>> {
        self.skipped.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.preview.publish(&mut candidates, preview_changed, |candidate, id| {
            candidate.row.candidate_id = Some(id);
            let echo = echo_digest(&candidate.row).ok_or_else(preview_changed)?;
            Ok(Some(PendingImport { row: candidate.stored.clone(), echo }))
        })?;
        Ok(candidates.into_iter().map(PreparedImport::into_candidate).collect())
    }

    pub(crate) fn save<R>(
        &self,
        requests: &[ImportRequest],
        save: impl FnOnce(Vec<(String, StoredConnection)>, &mut dyn FnMut()) -> Result<R>,
    ) -> Result<R> {
        let choices = requests.iter().map(choices).collect::<Result<Vec<_>>>()?;
        let ids = choices.iter().map(|(id, ..)| *id).collect::<Vec<_>>();
        self.preview.select(&ids, preview_changed, |rows, retire| {
            let candidates = rows
                .into_iter()
                .zip(choices)
                .map(|(mut pending, (_, alias, environment, echo))| {
                    if echo.is_some_and(|echo| echo_digest(echo).as_ref() != Some(&pending.echo)) {
                        return Err(preview_changed());
                    }
                    pending.row.environment = environment;
                    Ok((alias.clone(), pending.row))
                })
                .collect::<Result<Vec<_>>>()?;
            save(candidates, retire)
        })
    }

    #[cfg(test)]
    pub(crate) fn expire(&self) {
        self.preview.expire();
        self.skipped.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

fn choices(request: &ImportRequest) -> Result<(&str, &String, Environment, Option<&ImportCandidate>)> {
    let (id, alias, environment, echo) = match request {
        ImportRequest::Selection(selection) => {
            (selection.candidate_id.as_str(), &selection.alias, selection.environment, None)
        }
        ImportRequest::Echo(row) => {
            (row.candidate_id.as_deref().ok_or_else(preview_changed)?, &row.alias, row.environment, Some(row.as_ref()))
        }
    };
    Ok((id, alias, environment, echo))
}

// Keep only the prepared row and a digest of its old desktop echo, ignoring user choices.
fn echo_digest(candidate: &ImportCandidate) -> Option<Vec<u8>> {
    let mut echo = candidate.clone();
    echo.alias.clear();
    echo.environment = Environment::Development;
    let bytes = serde_json::to_vec(&echo).ok()?;
    Some(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref().to_vec())
}

fn preview_changed() -> Error {
    Error::invalid(t!("engine.import.preview_changed"))
}

#[cfg(test)]
#[test]
fn export_types() {
    if let Some(dir) = std::env::var_os("TS_RS_EXPORT_DIR") {
        let config = ts_rs::Config::new().with_out_dir(dir);
        <ImportSelection as ts_rs::TS>::export(&config).unwrap();
    }
}

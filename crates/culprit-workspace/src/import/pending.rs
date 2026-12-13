use std::sync::Mutex;

use culprit_model::{
    error::{Error, Result},
    t,
};

use super::{ImportCandidate, PreparedImport, PreparedImportScan, SkippedImport};
use crate::{ImportSelection, connection_preview::PendingPreview, store::StoredConnection};

#[derive(Default)]
pub(crate) struct PendingImports {
    preview: PendingPreview,
    skipped: Mutex<Vec<SkippedImport>>,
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
            Some(candidate.stored.clone())
        })?;
        Ok(candidates.into_iter().map(PreparedImport::into_candidate).collect())
    }

    pub(crate) fn save<R>(
        &self,
        selections: &[ImportSelection],
        save: impl FnOnce(Vec<(String, StoredConnection)>, &mut dyn FnMut()) -> Result<R>,
    ) -> Result<R> {
        self.preview.select(selections, preview_changed, save)
    }

    #[cfg(test)]
    pub(crate) fn expire(&self) {
        self.preview.expire();
        self.skipped.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

fn preview_changed() -> Error {
    Error::invalid(t!("engine.import.preview_changed"))
}

//! SQLite native facts (`SqliteFact`).

use crate::SnapshotDraft as Snapshot;
use crate::facts::EngineFact;
use crate::facts::NativeSlot;
use crate::facts::required::RequiredAnswers;
use crate::facts::singleton::snapshot_field;
use crate::redact::SourceLabels;
use crate::telemetry::publication::PreparedNative;
use culprit_model::MeasurementScope;
use culprit_model::Result;
use culprit_model::{DatabaseIdentity, GrammarProfile, SensitiveKind, StampLookup};
use culprit_protocol::{DefinitionFields, ObservedSourceId, redact::FactShareDisposition};
use culprit_sqlite_knowledge::file::SqliteFileHealth;
use std::mem::discriminant;

pub mod selected;

use culprit_sqlite_knowledge::evidence::SqliteFact;

impl From<SqliteFact> for EngineFact {
    fn from(fact: SqliteFact) -> Self {
        Self::Sqlite(fact)
    }
}

impl EngineFact {
    pub fn as_file_health(&self) -> Option<&SqliteFileHealth> {
        let Self::Sqlite(fact) = self else { return None };
        Some(fact.file_health())
    }
}

impl RequiredAnswers for SqliteFact {
    fn snapshot_slot(&self) -> Option<(NativeSlot, (&str, MeasurementScope))> {
        Some((NativeSlot::Sqlite(discriminant(self)), self.singleton_envelope()))
    }

    fn redact_sample(&mut self, _: &GrammarProfile) {
        // Counts and sizes of the file.
        let SqliteFact::FileHealth(_) = self;
    }

    fn record_definitions<'a>(&'a self, _: &mut DefinitionFields<'a, '_>) {}

    fn prepare_publication(&self, _: &mut PreparedNative) -> Result<()> {
        Ok(())
    }

    fn withdraw_for_sharing(&mut self, _: &StampLookup<'_>) -> FactShareDisposition {
        FactShareDisposition::Keep
    }

    fn redact_for_sharing(
        &mut self,
        _: &GrammarProfile,
        _: &DatabaseIdentity,
        _: &mut ObservedSourceId,
        _: &mut SourceLabels<'_, '_>,
        lookup: &StampLookup<'_>,
    ) -> FactShareDisposition {
        crate::redact::redact_counter_reference(&mut self.file_health_mut().before, lookup)
    }

    fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str)) {
        if let Some(reference) = self.file_health().before.as_ref().and_then(|before| before.reference.as_ref()) {
            crate::redact::visit::visit_reference(reference, visit);
        }
    }
}

snapshot_field!(Sqlite, SqliteFact::FileHealth(SqliteFileHealth) => file_health,
    edit file_health_mut,
    set set_file_health(SqliteFileHealth)
);

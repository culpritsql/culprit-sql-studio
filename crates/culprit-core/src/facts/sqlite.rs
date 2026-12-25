//! SQLite native facts (`SqliteFact`).

use crate::SnapshotDraft as Snapshot;
use crate::facts::{EngineFact, NativeSlot, required::RequiredAnswers, singleton::snapshot_field};
use crate::redact::SourceLabels;
use crate::telemetry::publication::PreparedNative;
use culprit_model::{DatabaseIdentity, GrammarProfile, MeasurementScope, NativeIdentity, Result, redact::HiddenValues};
use culprit_protocol::{DefinitionFields, ObservedSourceId, redact::FactShareDisposition};
use culprit_sqlite_knowledge::evidence::SqliteFact;
use culprit_sqlite_knowledge::{file::SqliteFileHealth, foreign_keys::BrokenForeignKeys};
use std::mem::discriminant;

pub mod selected;

impl From<SqliteFact> for EngineFact {
    fn from(fact: SqliteFact) -> Self {
        Self::Sqlite(fact)
    }
}

impl EngineFact {
    pub fn as_file_health(&self) -> Option<&SqliteFileHealth> {
        let Self::Sqlite(fact) = self else { return None };
        fact.file_health()
    }
}

impl RequiredAnswers for SqliteFact {
    fn snapshot_slot(&self) -> Option<(NativeSlot, (&str, MeasurementScope))> {
        Some((NativeSlot::Sqlite(discriminant(self)), self.singleton_envelope()))
    }

    fn redact_sample(&mut self, _: &GrammarProfile) {
        self.withhold_row_ids();
    }

    fn record_definitions<'a>(&'a self, _: &mut DefinitionFields<'a, '_>) {}

    fn prepare_publication(&self, _: &mut PreparedNative) -> Result<()> {
        Ok(())
    }

    fn withdraw_for_sharing(&mut self, _: &mut HiddenValues) -> FactShareDisposition {
        FactShareDisposition::Keep
    }

    fn redact_for_sharing(
        &mut self,
        _: &GrammarProfile,
        _: &DatabaseIdentity,
        _: &mut ObservedSourceId,
        _: &mut SourceLabels,
    ) -> FactShareDisposition {
        self.withhold_row_ids();
        let Self::FileHealth(health) = self else { return FactShareDisposition::Keep };
        crate::redact::redact_counter_reference(&mut health.before)
    }

    fn redact_maintenance_statement(&mut self, _: &dyn Fn(&mut NativeIdentity)) {}
}

snapshot_field!(Sqlite, SqliteFact::FileHealth(SqliteFileHealth) => file_health,
    edit file_health_mut,
    set set_file_health(SqliteFileHealth)
);

snapshot_field!(Sqlite, SqliteFact::BrokenForeignKeys(BrokenForeignKeys) => broken_foreign_keys,
    set set_broken_foreign_keys(BrokenForeignKeys)
);

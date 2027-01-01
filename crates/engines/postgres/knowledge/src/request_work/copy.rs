//! A qualified COPY point retains native actor identity and bounded original work counters.
use super::{PostgresCopyCommand, PostgresCopyIo, PostgresCopyProgress};
use culprit_model::Counter;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, GrammarProfile, MeasurementScope, NativeIdentity, Result, plan::DefinitionPayload,
    time::canonical_time,
};
use culprit_protocol::{
    CollectionStop, DefinitionContentKind, NativeRow,
    declared_reads::{NestedTexts, ReadRow, Shared, Texts},
    request_work::{
        RequestWorkEvidence, RequestWorkPoint, redact_request_statement, request_work_key, valid_request_work_fields,
    },
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const COPY_SOURCE: &str = "pg_stat_progress_copy";
pub const COPY_MINIMUM_VERSION: u32 = 140_000;
pub const COPY_COLUMNS: &str = "p.command,p.type,p.bytes_processed::text AS bytes_processed,p.bytes_total::text AS bytes_total,\
     p.tuples_processed::text AS tuples_processed,p.tuples_excluded::text AS tuples_excluded,\
     pg_catalog.to_jsonb(p)->>'tuples_skipped' AS tuples_skipped";

pub fn matches_identity(actor: &ActivityKey, scope: ActivityScopeBasis, statement: &NativeIdentity) -> bool {
    let Some(request) = &actor.request else { return false };
    scope == ActivityScopeBasis::SessionDatabase
        && postgres_actor_is_valid(actor)
        && family_knowledge::activity::statement_identity(
            &actor.session.id,
            &actor.session.generation,
            &request.generation,
        ) == *statement
}

fn postgres_actor_is_valid(actor: &ActivityKey) -> bool {
    actor
        .session
        .id
        .parse::<u32>()
        .is_ok_and(|pid| pid > 0 && pid <= i32::MAX as u32 && pid.to_string() == actor.session.id)
        && canonical_time(&actor.session.generation).is_ok()
        && actor
            .request
            .as_ref()
            .is_some_and(|request| request.id == "statement" && canonical_time(&request.generation).is_ok())
        && actor.transaction.is_none()
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct PostgresCopyWorkObservation {
    pub observed_at: String,
    pub actor: ActivityKey,
    pub database: String,
    /// Request schema and session default schema are different source facts.
    pub scope: ActivityScopeBasis,
    pub statement_identity: NativeIdentity,
    pub statement: DefinitionPayload,
    pub progress: Box<PostgresCopyProgress>,
}

impl RequestWorkEvidence for PostgresCopyWorkObservation {
    const ENGINE: culprit_model::EngineId = crate::ID;

    fn point_in(&self, _context: &culprit_protocol::NativeReadContext) -> Option<RequestWorkPoint<'_>> {
        self.is_valid().then_some(RequestWorkPoint {
            scope: self.scope,
            statement: &self.statement,
            database: &self.database,
            actor: &self.actor,
            statement_identity: &self.statement_identity,
            observed_at: &self.observed_at,
        })
    }
}

impl ReadRow for PostgresCopyWorkObservation {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &[],
        // Only the live view asks for the text, and it saves no row.
        asked: &["statement"],
        record: |work, fields| fields.add(DefinitionContentKind::Sql, "statement", &work.statement),
        mask: |work, grammar| work.redact(grammar),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        Self::key(self)
    }
    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }
}

impl PostgresCopyWorkObservation {
    pub fn is_valid(&self) -> bool {
        valid_request_work_fields(&self.observed_at, &self.actor, &self.database, self.scope, &self.statement)
            && matches_identity(&self.actor, self.scope, &self.statement_identity)
            && self.progress.is_valid()
    }

    pub fn key(&self) -> Result<String> {
        request_work_key(self.is_valid(), &self.actor, &self.statement_identity, &self.database, self.scope)
    }

    pub fn redact(&mut self, grammar: &GrammarProfile) {
        let Self { observed_at, actor, database, scope, statement_identity, statement, progress } = self;
        culprit_model::redact::public((observed_at, actor, database, scope, statement_identity, progress));
        redact_request_statement(statement, grammar);
    }
}

impl PostgresCopyProgress {
    pub fn decode(row: &impl NativeRow) -> Result<Self> {
        let invalid = || CollectionStop::InvalidPage.error();
        let text = |name| row.value(name).flatten().filter(|value| !value.is_empty()).ok_or_else(invalid);
        let counter = |name| -> Result<Option<Counter>> {
            let value = row.value(name).ok_or_else(invalid)?;
            value.map(Counter::parse).transpose().map_err(|_| invalid())
        };
        let point = Self {
            database_oid: text("database_oid")?.into(),
            relation_oid: text("relation_oid")?.into(),
            command: PostgresCopyCommand::from_native(text("command")?).ok_or_else(invalid)?,
            io_type: PostgresCopyIo::from_native(text("type")?).ok_or_else(invalid)?,
            bytes_processed: counter("bytes_processed")?,
            bytes_total: counter("bytes_total")?,
            tuples_processed: counter("tuples_processed")?,
            tuples_excluded: counter("tuples_excluded")?,
            tuples_skipped: counter("tuples_skipped")?,
        };
        point.is_valid().then_some(point).ok_or_else(invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct Row(BTreeMap<&'static str, Option<&'static str>>);

    impl NativeRow for Row {
        fn value(&self, name: &str) -> Option<Option<&str>> {
            self.0.get(name).copied()
        }
    }

    #[test]
    fn copy_native_counters_keep_null_zero_and_exact_digits_distinct() {
        let mut row = Row(BTreeMap::from([
            ("database_oid", Some("13")),
            ("relation_oid", Some("0")),
            ("command", Some("COPY TO")),
            ("type", Some("PIPE")),
            ("bytes_processed", Some("9007199254740993")),
            ("bytes_total", Some("0")),
            ("tuples_processed", Some("3")),
            ("tuples_excluded", None),
            ("tuples_skipped", None),
        ]));
        let point = PostgresCopyProgress::decode(&row).unwrap();
        assert_eq!(point.bytes_processed, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(point.bytes_total, Some(Counter::new(0)));
        assert_eq!(point.tuples_skipped, None);
        row.0.remove("tuples_skipped");
        assert!(PostgresCopyProgress::decode(&row).is_err());
        row.0.insert("tuples_skipped", Some("00"));
        assert!(PostgresCopyProgress::decode(&row).is_err());
    }
}

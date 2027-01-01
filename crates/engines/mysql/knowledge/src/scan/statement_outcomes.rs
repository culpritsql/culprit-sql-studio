//! Preserve the native digest roster and exact counters read with the ordinary workload.
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    Counter, DatabaseIdentity, ErrorCode, NativeQueryIdentity, ObservationWindow, Result, SourceFailure,
    StateSourceCoverage, UtcInstant, coverage::WhyPartial, message,
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, SourcePartition};

use crate::{invalid, reads::NativeEvidenceRow, workload::SUMMARY};

pub struct DigestPoint {
    pub identity: NativeQueryIdentity,
    pub observed_at: UtcInstant,
    pub executions: Counter,
    pub errors: Option<Counter>,
    pub warnings: Option<Counter>,
}

impl DigestPoint {
    pub fn decode(
        row: &impl NativeEvidenceRow,
        database: &str,
        columns: &BTreeSet<String>,
        has_birth: bool,
    ) -> Result<Self> {
        let optional = |name| -> Result<_> {
            if columns.contains(name) { Ok(row.unsigned(name)?.map(Counter::new)) } else { Ok(None) }
        };
        let errors = optional("SUM_ERRORS")?;
        let warnings = optional("SUM_WARNINGS")?;
        let executions = Counter::new(row.unsigned("calls")?.ok_or_else(invalid)?);
        let identity = digest_identity(row, database, has_birth)?;
        let observed_at =
            UtcInstant::try_from(row.native_text("observed_at")?.ok_or_else(invalid)?).map_err(|_| invalid())?;
        if !identity.is_valid() {
            return Err(invalid());
        }
        Ok(Self { identity, observed_at, executions, errors, warnings })
    }
}

/// A digest's statement identity is independent of the process that read it.
pub fn digest_identity(row: &impl NativeEvidenceRow, database: &str, has_birth: bool) -> Result<NativeQueryIdentity> {
    let schema = row.native_text("schema_name")?;
    if schema.as_deref() != Some(database) || database.is_empty() {
        let refused = invalid();
        return Err(match schema {
            // Whoever reads the whole list loses it with this row, so the reason has to say more than "invalid".
            Some(found) => refused.with_message(message!(
                "provider.mysql.workload.other_database",
                database = database,
                found = found
            )),
            None => refused,
        });
    }
    let digest = row.native_text("digest")?.ok_or_else(invalid)?;
    if !crate::workload::native_digest(&digest) {
        return Err(invalid());
    }
    let mut qualifiers = BTreeMap::from([("schema".into(), database.into())]);
    // A native entry's birth is not the lifetime of the process reading it.
    if has_birth && let Some(birth) = row.unsigned("first_seen_us")?.filter(|birth| *birth > 0) {
        qualifiers.insert("first_seen_us".into(), birth.to_string());
    }
    Ok(NativeQueryIdentity { query_id: digest, qualifiers })
}

pub struct StatementOutcomeRead {
    context: Option<Box<NativeReadContext>>,
    source: StateSourceCoverage,
    points: Vec<DigestPoint>,
}

impl Default for StatementOutcomeRead {
    fn default() -> Self {
        Self::unavailable(ErrorCode::Unsupported, None)
    }
}

impl StatementOutcomeRead {
    pub fn unavailable(failure: impl Into<SourceFailure>, stopped: Option<CollectionStop>) -> Self {
        Self {
            context: None,
            source: StateSourceCoverage::unavailable(SUMMARY.into(), failure, stopped),
            points: vec![],
        }
    }

    pub fn new(database: DatabaseIdentity, points: Vec<DigestPoint>) -> Result<Self> {
        if database.engine != crate::ID || points.len() > CollectionBudget::upper_limits().max_snapshot_rows as usize {
            return Err(invalid());
        }
        let mut keys = BTreeSet::new();
        for point in &points {
            if !crate::digest_history::matches_schema(&point.identity, &database.database)
                || !keys.insert(point.identity.statement_counter_key()?)
            {
                return Err(invalid());
            }
        }
        let context = ObservationWindow::covering(points.iter().map(|point| &point.observed_at)).map(|window| {
            Box::new(NativeReadContext {
                target: database.into(),
                partition: SourcePartition::Target,
                observed_from: window.observed_from.into(),
                observed_until: window.observed_until.into(),
                database_writable: None,
            })
        });
        if context.as_ref().is_some_and(|context| !context.is_valid()) {
            return Err(invalid());
        }
        let source = StateSourceCoverage::partial(SUMMARY.into(), points.len() as u32, WhyPartial::FilteredLog);
        Ok(Self { context, source, points })
    }

    pub fn context(&self) -> Option<&NativeReadContext> {
        self.context.as_deref()
    }

    pub fn into_parts(self) -> (Option<Box<NativeReadContext>>, StateSourceCoverage, Vec<DigestPoint>) {
        (self.context, self.source, self.points)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_bounds_order_native_instants_across_offsets_and_precision() {
        let start = "2026-03-01T12:30:00+01:00";
        let middle = "2026-03-01T12:00:00Z";
        let end = "2026-03-01T12:00:00.000000001Z";
        for times in [[start, middle, end], [end, middle, start]] {
            let points = times
                .into_iter()
                .enumerate()
                .map(|(index, at)| DigestPoint {
                    identity: NativeQueryIdentity {
                        query_id: format!("{index:032x}"),
                        qualifiers: [("schema".into(), "shop".into())].into(),
                    },
                    observed_at: UtcInstant::parse(at).unwrap(),
                    executions: Counter::new(1),
                    errors: None,
                    warnings: None,
                })
                .collect();
            let target = DatabaseIdentity::server(crate::ID, "shop", "fixture.invalid", 3306, None);
            let read = StatementOutcomeRead::new(target, points).unwrap();
            let context = read.context().unwrap();
            assert_eq!(context.observed_from, start);
            assert_eq!(context.observed_until, end);
        }
    }
}

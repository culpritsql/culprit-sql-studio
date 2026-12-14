//! Preserve the native digest roster and exact counters read with the ordinary workload.
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    Counter, DatabaseIdentity, ErrorCode, NativeQueryIdentity, ObservationBounds, Result, StateSourceCoverage,
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, SourcePartition};

use crate::{invalid, reads::NativeEvidenceRow, workload::SUMMARY};

pub struct DigestPoint {
    pub identity: NativeQueryIdentity,
    pub observed_at: String,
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
        let observed_at = row.native_text("observed_at")?.filter(|value| !value.is_empty()).ok_or_else(invalid)?;
        if !identity.is_valid() || observed_at.len() > 64 || chrono::DateTime::parse_from_rfc3339(&observed_at).is_err()
        {
            return Err(invalid());
        }
        Ok(Self { identity, observed_at, executions, errors, warnings })
    }
}

/// A digest's statement identity is independent of the process that read it.
pub fn digest_identity(row: &impl NativeEvidenceRow, database: &str, has_birth: bool) -> Result<NativeQueryIdentity> {
    let schema = row.native_text("schema_name")?;
    if schema.as_deref() != Some(database) || database.is_empty() {
        return Err(invalid());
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
    pub fn unavailable(code: ErrorCode, stopped: Option<CollectionStop>) -> Self {
        Self { context: None, source: StateSourceCoverage::unavailable(SUMMARY.into(), code, stopped), points: vec![] }
    }

    pub fn new(database: DatabaseIdentity, points: Vec<DigestPoint>) -> Result<Self> {
        if database.engine != crate::ID || points.len() > CollectionBudget::upper_limits().max_snapshot_rows as usize {
            return Err(invalid());
        }
        let mut keys = BTreeSet::new();
        for point in &points {
            if !crate::digest_history::matches_schema(&point.identity, &database.database)
                || point.observed_at.len() > 64
                || !keys.insert(point.identity.statement_counter_key()?)
            {
                return Err(invalid());
            }
        }
        let mut clocks = points.iter().map(|point| point.observed_at.as_str());
        // The published native bounds bracket the same read as the roster.
        let context = clocks.next().map(|first| {
            let (from, until) = clocks.fold((first, first), |(from, until), at| (from.min(at), until.max(at)));
            Box::new(NativeReadContext {
                target: database.into(),
                partition: SourcePartition::Target,
                observed_from: from.into(),
                observed_until: until.into(),
                database_writable: None,
            })
        });
        if let Some(context) = &context {
            let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until).ok_or_else(invalid)?;
            if !context.is_valid() || points.iter().any(|point| !bounds.contains(&point.observed_at)) {
                return Err(invalid());
            }
        }
        let source = StateSourceCoverage::observed(SUMMARY.into(), points.len() as u32, false);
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
                    observed_at: culprit_model::UtcInstant::parse(at).unwrap().into(),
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

//! Admit native retry rows before their owner interprets the counters.

use crate::Finding;
use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, SectionProvenance, UtcInstant, t};
use culprit_yugabyte_knowledge::retry_check::{InternalRetriesDiagnosis, RetryReading};

const ID: &str = "internal-retries";

pub fn internal_retries_info() -> CheckInfo {
    CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.internal_retries.info.title"),
        category: Category::Queries,
        engines: vec![crate::engine_ids::YUGABYTE],
        requires: vec![],
        description: t!("check.internal_retries.info.description"),
    }
}

check!(InternalRetriesCheck: internal_retries_info, kit = run, evidence = &[Evidence::Query(QueryMeasure::InternalRetries)]);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>) -> crate::Result<InternalRetriesDiagnosis> {
    let snapshot = source.wire();
    let access = crate::EngineAccess::admitted(source.engine());
    let owner = crate::native_spec(source.engine());
    let mut admitted = crate::analysis::support::app_queries_in(snapshot, access).peekable();
    let rows = snapshot
        .queries()
        .iter()
        .enumerate()
        .filter_map(|(query_position, query)| {
            if !std::ptr::eq(*admitted.peek()?, query) {
                return None;
            }
            admitted.next();
            let (member, counts) = owner.query_retries(query)?;
            Some(RetryReading {
                query_position,
                identity: query.native_identity.clone()?,
                member,
                counts: crate::analysis::portable::query_retry_counts(counts),
            })
        })
        .collect();
    let origin = SectionProvenance {
        engine: source.engine().id(),
        scan_id: Some(snapshot.id.clone()),
        database: snapshot.identity.clone(),
        taken_at: UtcInstant::parse(&snapshot.taken_at)?,
    };
    Ok(InternalRetriesDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(origin, rows),
        crate::analysis::support::query_handle_of,
    ))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> crate::Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&bind(source)?])?.into_iter().map(Finding::from).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{signals::DocdbStatementMetrics, telemetry::NativeQueryIdentity};

    #[test]
    fn frequent_recorded_retries_require_an_exact_local_query_and_sufficient_attempts_and_calls() {
        let mut query = crate::analysis::support::tests::sample();
        query.id = "-42".into();
        query.text = "UPDATE orders SET amount = amount + 1 WHERE id = 1".into();
        query.native_identity = Some(NativeQueryIdentity {
            query_id: query.id.clone(),
            qualifiers: [("database_oid", "16384"), ("node", "0123456789abcdef0123456789abcdef"), ("userid", "10")]
                .map(|(k, v)| (k.into(), v.into()))
                .into(),
        });
        for (calls, total, expected) in [
            (240., Some(culprit_model::Counter::new(1352)), true),
            (240., Some(culprit_model::Counter::new(0)), false),
            (21., Some(culprit_model::Counter::new(10)), false),
            (20., Some(culprit_model::Counter::new(10)), true),
            (9., Some(culprit_model::Counter::new(30)), false),
            (20., None, false),
        ] {
            query.executions = calls;
            query.costs = Some(crate::QueryCosts {
                docdb: Some(DocdbStatementMetrics { retries: total, ..Default::default() }),
                ..Default::default()
            });
            let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::YUGABYTE);
            snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
            assert_eq!(!evaluate_retries(&snapshot).is_empty(), expected, "{calls} / {total:?}");
            snapshot.workload.as_mut().unwrap().queries[0].native_identity = None;
            assert!(evaluate_retries(&snapshot).is_empty());
            snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
            snapshot.server.engine = crate::engine_ids::POSTGRES;
            let roster = culprit_portable_roster::builtin_roster();
            assert!(crate::ResolvedSnapshot::resolve(&snapshot, &roster).is_err());
        }
    }

    fn evaluate_retries(snapshot: &crate::SnapshotDraft) -> Vec<Finding> {
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
        let prepared = crate::analysis::portable::ScanInputs::new(source).unwrap();
        let slots = culprit_check_kit::Contributions::default();
        run(source, &prepared.scan(&slots).unwrap()).unwrap()
    }
}

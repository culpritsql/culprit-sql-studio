//! Each fact of a finding is in its shared copy, or it's hidden for a reason that somebody wrote down.

use super::{finding_with_current_plan, redact_finding_in, titled};
use crate::FindingFacts;
use crate::redact::redact_finding_for_profile;
use culprit_model::finding::{self as portable, *};
use culprit_model::{
    derived_diagnosis::DerivedAttributionStatus, message, reports::digest::PlanBaseline, resources::*,
};
use culprit_mssql_portable::Handle;
use culprit_protocol::derived_diagnosis::{CaseVerdict, DerivedCase, DerivedConfidence, DerivedImpact};
use serde_json::{Map, Value, json};

/// What no shared copy has, and why.
const HIDDEN: &[(&str, &str)] =
    &[("statement", "the text of a migration's statement, and a place that allows an edit only in the original")];

/// Every fact has a value here. A new fact needs one too, because the compiler asks for it.
pub(super) fn every_fact() -> FindingFacts {
    let hour = json!({
        "interval": {"native_id": "71", "from": "2030-05-06T04:00:00Z", "until": "2030-05-06T05:00:00Z"},
        "intervals": 1,
        "work": culprit_model::workload::family::RecordedWork::nothing(),
    });
    let query = json!({"query_id": "2041", "qualifiers": {"query_hash": "0A"}});
    let recorded_statement = json!({
        "statement": {
            "id": {"kind": "hash-only", "hash": "0A", "schema": null},
            "basis": "query-hash-only",
            "text_digest": null,
            "differs_in": [],
            "also_in_callers": false,
            "members": [{
                "query": query,
                "object": "app.save_order",
                "plans": [{"plan_id": "3307", "query": query, "qualifiers": {}}],
                "periods": [hour],
            }],
            "omitted": null,
        },
        "shares": [],
        "over_day": [],
        "call_pattern": null,
        "omitted_plans": 2,
    });
    let sampled_hour = json!({
        "statement": {"kind": "hash-only", "hash": "0A", "schema": null},
        "from": "2030-05-06T04:00:00Z",
        "watched_seconds": 3_600,
        "own": {"estimated_ms": 600_000.0, "samples": 40},
        "whole": {"estimated_ms": 900_000.0, "samples": 60},
        "earlier": {"compared": "unusual", "hours": 24, "read": 24, "in_incident": 0, "highest": 9.0, "last": null},
    });
    let base = portable::FindingFacts {
        advice: AdviceFacts { diagnostic_cleanup: true, ..Default::default() },
        cause: Some(FindingCause::Sort),
        workload_dependency: Some(WorkloadDependency::Independent),
        table: Some("app.orders".into()),
        catalog_refs: vec![CatalogObjectRef::Table { schema: "app".into(), table: "orders".into() }],
        histogram_columns: vec!["state".into()],
        index_keys: vec!["customer".into()],
        deadlock_group: Some(culprit_model::plan::deadlock::DeadlockGroup {
            pattern: culprit_model::deadlock::DeadlockPattern::KeyLookup,
            objects: vec!["app.items".into(), "app.orders".into()],
        }),
        incidents: vec![culprit_model::Digest::sha256(b"one of its deadlocks")],
        lock_wait: Some(FindingLockWait { ms: 1.0, versioning_candidate: true }),
        recorded_statement: Some(serde_json::from_value(recorded_statement).unwrap()),
        sampled_hour: Some(serde_json::from_value(sampled_hour).unwrap()),
        outlook: Some(culprit_model::outlook::Outlook::WaitsForEachOther {
            waited_ms: 7.0,
            elapsed_ms: 20.0,
            hours: 24,
            read: 24,
        }),
        plan_change: Some(FindingPlanChange { from: "11".into(), to: "12".into() }),
        plan_timeline: Some(PlanTimelineWording {
            query: "2041".into(),
            change: FindingPlanChange { from: "11".into(), to: "12".into() },
            single_query: "One query".into(),
            named_query: "Query 2041".into(),
        }),
        recommended_plan: Some(FindingPlanRecommendation { plan: "11".into(), cpu_saved_share: Some(0.5) }),
        runtime_variation: Some(FindingRuntimeVariation::RuntimeTail),
        bloat: Some(FindingBloat { bytes: 1.0, share: 0.5 }),
        log_write: Some(FindingLogWrite { bytes: 1.0, per_row: None }),
        large_rows: Some(FindingLargeRows { rows: 1.0, size: 2.0, large: 3.0 }),
        query_part: Some(culprit_model::finding::QueryPart::HadTheTrouble),
        query_share: None,
        used_storage: vec![culprit_model::finding::StatementStorage {
            query: "2041".into(),
            used: culprit_model::workload::share::StorageUse {
                work: culprit_model::workload::share::StorageWork::PagesRead,
                own: 1.0,
                listed: 2.0,
            },
        }],
        storage_point: Some(StoragePointRef { source: "files".into(), key: "orders_data".into() }),
        storage_files: vec![FileReference {
            name: "orders_data".into(),
            kind: culprit_model::FileKind::Data,
            context: FileIoContext::STORAGE,
            database: None,
            scope: None,
            stats_reset: None,
            write_operation: None,
        }],
        cleanup_holder: Some("slot-7".into()),
        cleanup_horizon: Some(CleanupHorizon::Data),
        cleanup_retention_key: Some("slots:7".into()),
        cleanup_visibility_complete: Some(true),
        cleanup_tied_holders: Some(2),
        nothing_to_check: Some(NothingToCheck::WhileSmall),
        statement: Some(StatementEvidence { sql: "SELECT 'private-note'".into(), start: 0, end: 21, line: 1 }),
        uncosted_plan_explained: Some(true),
        explains_elapsed_time: Some(ElapsedTimeExplanation::Direct),
        refine_role: Some(FindingRole::HeavyQuery),
        fix_kind: Some(FixActionKind::Diagnostic),
        index_advice: Some(IndexAdviceRole::Add),
        signal_slot: Some(DashboardSignalSlot::Deadlocks),
        focuses_plan_view: true,
        last_seen_by_first_scan: true,
        messages: FindingMessages::default(), // `titled` adds the recipe of the title.
        plan_baseline: Some(PlanBaseline {
            query: "2041".into(),
            mean_ms: 1.0,
            observed_until: "2030-05-06T05:00:00Z".into(),
        }),
        rule_id: Some("sql-lint:select-star".into()),
        original_row: Some(Box::new(OriginalRow {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            source: culprit_model::SourceId::from_static("cached rows"),
            capture: culprit_model::CaptureIdentity {
                observation_id: "read".into(),
                revision: Some(culprit_model::CaptureRevision {
                    outbox_id: "outbox".into(),
                    owner_epoch: "1".into(),
                    sequence: "2".into(),
                }),
            },
            named_by: [("handle".into(), Handle::from("0x0102").into()), ("offset".into(), "0".into())].into(),
            snapshot_key: "read-key".into(),
            observation_key: "row-key".into(),
        })),
    };
    let known = DerivedAttributionStatus::CandidatesOnly;
    let reasons = vec![culprit_checks::case::words::status(known).into()];
    let verdict = CaseVerdict {
        status: known,
        headline: None,
        confidence: DerivedConfidence { level: Confidence::Medium, reasons },
        impact: DerivedImpact { score: 40.0, waiting: None, shares: vec![], over_day: vec![] },
    };
    let case = Some(Box::new(DerivedCase::new(verdict, vec![], Default::default())));
    FindingFacts { base, case }
}

fn fields(facts: &FindingFacts) -> Map<String, Value> {
    let Value::Object(fields) = serde_json::to_value(facts).unwrap() else { panic!("an object") };
    fields
}

#[test]
fn every_fact_of_a_finding_is_shared_unless_a_reason_says_why_not() {
    let (snapshot, mut finding) = finding_with_current_plan();
    finding.queries.clear();
    finding.metrics.clear();
    finding.verify.clear();
    finding.caveats.clear();
    finding.fix = None;
    finding.facts = every_fact();
    let finding = titled(&finding, message!("check.deadlocks.counter.verify"));
    let original = fields(&finding.facts);
    let unset = fields(&FindingFacts::default());
    for (name, value) in &original {
        assert_ne!(unset.get(name), Some(value), "{name} needs a value here, or nobody sees that it gets lost");
    }

    let roster = culprit_portable_roster::builtin_roster();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let published = redact_finding_for_profile(&finding, admitted.engine().spec()).unwrap();
    for shared in [published, redact_finding_in(&finding, &admitted).unwrap()] {
        assert!(shared.facts.plan_timeline.is_none() && shared.facts.storage_point.is_none(), "for the pipeline only");
        let shared = fields(&shared.facts);
        let lost: Vec<_> = original.keys().filter(|name| !shared.contains_key(*name)).map(String::as_str).collect();
        assert_eq!(lost, HIDDEN.iter().map(|(name, _)| *name).collect::<Vec<_>>());
        for (name, value) in &shared {
            assert_eq!(Some(value), original.get(name), "{name}");
        }
        assert!(!serde_json::to_string(&shared).unwrap().contains("private-note"));
    }
}

use culprit_model::{
    FileKind,
    coverage::sources,
    posture::{POSTURE_SOURCE, PostureSnapshot},
    resources::{FileScope, SpaceUsage},
    workload::{PlanVariant, QueryFamily},
};
use culprit_mssql::{
    plan_cache::PlanCacheUse,
    snapshot_facts::MssqlSnapshotFacts,
    workload_advice::{TuningAdvice, TuningRecommendation, tuning},
};
use serde_json::json;

use super::{draft, fixture, sequence};
use crate::{SnapshotDraft, source_id};

fn space(kind: FileKind, name: &str, used_bytes: f64, reuse_wait: Option<&str>) -> SpaceUsage {
    SpaceUsage {
        origin: None,
        parts: Vec::new(),
        name: name.into(),
        kind,
        scope: FileScope::Database,
        total_bytes: 1_000_000_000.0,
        used_bytes,
        growth_enabled: Some(false),
        limit_bytes: None,
        reuse_wait: reuse_wait.map(str::to_owned),
    }
}

/// Nobody checks it, backs it up or watches its files.
pub(super) fn unattended() -> SnapshotDraft {
    let read = [
        POSTURE_SOURCE,
        source_id::FILE_CAPACITY,
        source_id::LOG_CAPACITY,
        source_id::TEMP_CAPACITY,
        sources::SEQUENCE_CAPACITY,
    ];
    let mut scan = draft(fixture(&culprit_mssql_portable::PROFILE), &read);
    scan.set_posture(Some(Box::new(PostureSnapshot {
        unencrypted_sessions: Some(4),
        auditing_enabled: Some(false),
        last_full_backup_days: Some(20.0),
        last_integrity_check_days: Some(45.0),
        ..Default::default()
    })));
    scan.set_spaces(vec![
        space(FileKind::Data, "PRIMARY", 970_000_000.0, None),
        space(FileKind::Log, "Transaction log", 900_000_000.0, Some("ACTIVE_TRANSACTION")),
    ]);
    scan.set_sequences(vec![sequence("invoice_number", i32::MAX as u32 - 50)]);
    scan
}

/// What Query Store and the plan cache remember about statements.
pub(super) fn recorded_statements() -> SnapshotDraft {
    const ONE_CUSTOMER: &str = "SELECT id FROM app.orders WHERE customer_id = @P1";
    let plan = |id: &str, executions: f64, mean_time_ms: f64| -> PlanVariant {
        serde_json::from_value(json!({
            "id": id, "executions": executions, "total_time_ms": executions * mean_time_ms,
            "mean_time_ms": mean_time_ms, "first_seen": null, "last_seen": null, "is_forced": false
        }))
        .unwrap()
    };
    let one_literal = |id: u32| format!("SELECT id FROM app.orders WHERE reference = 'A{id}'");
    let fixture = fixture(&culprit_mssql_portable::PROFILE)
        .query("42", ONE_CUSTOMER, |query| {
            query.plans = vec![plan("815", 980.0, 2.0), plan("685", 20.0, 3_400.0)];
            query.total_time_ms = query.plans.iter().map(|plan| plan.total_time_ms).sum();
            query.mean_time_ms = query.total_time_ms / query.executions;
        })
        .query("51", &one_literal(51), |_| {})
        .query("52", &one_literal(52), |_| {})
        .with(|fields| {
            fields.query_families.push(QueryFamily {
                key: "0x0123456789ABCDEF".into(),
                sample: one_literal(51),
                variants: 4_000.0,
                executions: 4_000.0,
                total_time_ms: 4_000.0,
                cached_bytes: Some(200_000_000.0),
                query_ids: vec!["51".into(), "52".into()],
            });
        });
    let mut scan = draft(fixture, &[tuning::SOURCE, culprit_mssql::read_sources::query_store::PLAN_CACHE_USE.id]);
    let advice = TuningRecommendation {
        name: "PR_9".into(),
        kind: "FORCE_LAST_GOOD_PLAN".into(),
        state: Some("Active".into()),
        query_id: Some("9".into()),
        recommended_plan_id: Some("9".into()),
        regressed_plan_id: Some("3".into()),
        estimated_gain: Some(0.75),
        ..Default::default()
    };
    let tuning = TuningAdvice { recommendations: vec![advice], ..Default::default() };
    let plan_cache = PlanCacheUse {
        single_use_plans: 30_000.0,
        single_use_bytes: 900_000_000.0,
        total_plans: 40_000.0,
        total_bytes: 1_500_000_000.0,
    };
    scan.native =
        Some(MssqlSnapshotFacts { tuning: Some(tuning), plan_cache: Some(plan_cache), ..Default::default() }.into());
    crate::analysis::checks::mssql::compilation_policy::tests::install(&mut scan);
    crate::analysis::statement_grant_fixture::install(&mut scan);
    scan
}

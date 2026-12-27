use culprit_model::{
    FileKind,
    coverage::sources,
    posture::{POSTURE_SOURCE, PostureSnapshot},
    resources::{FileScope, SpaceUsage},
    workload::{PlanVariant, QueryFamily, family::RecordedWork},
};
use culprit_mssql::{
    plan_cache::PlanCacheUse,
    plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
    snapshot_facts::MssqlSnapshotFacts,
    suspect_pages::{PageDamage, SuspectPage},
    workload_advice::{TuningAdvice, TuningRecommendation, tuning},
};
use serde_json::json;

use super::{draft, fixture, sequence};
use crate::{
    SnapshotDraft,
    analysis::views::mssql::{completed_spills, suspect_pages},
    source_id,
};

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
        culprit_mssql::suspect_pages::SOURCE,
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
    let mut damaged = suspect_pages::tests::read_of(scan.database_identity(), "1", "1");
    damaged.rows[0].row.pages.push(SuspectPage {
        file_id: 1,
        page_id: 4_711,
        damage: PageDamage::BadChecksum,
        last_reported_time_without_offset: "2019-12-30T15:00:00.123".into(),
    });
    scan.native = Some(MssqlSnapshotFacts { suspect_pages: Some(damaged), ..Default::default() }.into());
    scan
}

/// One statement that Query Store has as two queries, the slower one first, as its reader returns them. Together they did
/// 7% of the work.
pub(super) fn one_statement() -> SnapshotDraft {
    const READ: &str = "SELECT total FROM app.orders WHERE customer_id = @P1";
    let work =
        |calls: f64, elapsed_ms: f64| RecordedWork { calls, elapsed_ms: Some(elapsed_ms), ..RecordedWork::nothing() };
    let fixture = fixture(&culprit_mssql_portable::PROFILE)
        .query("61", READ, |query| (query.total_time_ms, query.mean_time_ms) = (40_000.0, 40.0))
        .query("62", READ, |query| (query.total_time_ms, query.mean_time_ms) = (30_000.0, 30.0))
        .other_work(930_000.0)
        .recorded_statement("0A", &[("61", work(1_000.0, 40_000.0)), ("62", work(1_000.0, 30_000.0))])
        .recorded_elsewhere(&work(10_000.0, 930_000.0));
    draft(fixture, &[])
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
    let mut scan = draft(
        fixture,
        &[tuning::SOURCE, culprit_mssql::read_sources::query_store::PLAN_CACHE_USE.id, CACHED_RUNTIME_READ_SOURCE],
    );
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
    crate::analysis::checks::own::mssql_tests::compilation_policy::install(&mut scan);
    crate::analysis::statement_grant_fixture::install(&mut scan);
    // 64 MB in each of the 17 runs.
    let mut spills = completed_spills::tests::fixture::Evidence::runtime(Some(17 * 8_192)).runtime_read();
    spills.description.target = scan.database_identity().into();
    culprit_mssql::facts::scan::set_cached_runtime(&mut scan, Some(Box::new(spills))).unwrap();
    scan
}

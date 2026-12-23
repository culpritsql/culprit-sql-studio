//! The per-database dashboard, composed from one report: a takeaway, the numbers behind it and the rows to open for
//! each of fourteen tiles. `now` (sessions right now) comes from a live read and is added with [`with_now`].

use crate::LiveState;
use culprit_check_kit::evidence::requirements::workload_absence_problem;
use culprit_checks::views::dashboard::{
    assembly::{DashboardAnalysis, DashboardReport},
    plans as portable_plans, right_now as portable_now,
    signal_tiles::LockedCheckSummary,
};
use culprit_model::Profile;
use culprit_model::reports::dashboard::{Dashboard, Tile};
#[cfg(test)]
use culprit_model::{Capability, Severity, t};

#[cfg(test)]
mod io_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod waits;

#[cfg(test)]
use culprit_checks::views::dashboard::database_time::trend;
use culprit_checks::views::dashboard::evidence::{DashboardFindings, DashboardReadings};
#[cfg(test)]
use culprit_checks::views::dashboard::waits::in_sentence;
#[cfg(test)]
use culprit_model::finding::DashboardSignalSlot;

fn readings(s: &crate::SnapshotDraft, access: culprit_model::EngineAccess) -> DashboardReadings<'_> {
    DashboardReadings {
        access,
        wait_policy: crate::native_spec(access.resolved()).waits().dashboard,
        server: &s.server,
        taken_at: &s.taken_at,
        pressure: s.pressure.as_ref().map(|pressure| &pressure.base),
        has_operational_health: s.has_operational_health(),
        settings: &s.settings,
        sources: &s.sources,
        notes: &s.notes,
    }
}

fn finding_evidence(findings: &[crate::Finding]) -> DashboardFindings<'_> {
    DashboardFindings::from_findings(findings.iter().map(|finding| &finding.base))
}

/// What the storage tile will say, for the report's summary. `None` when the scan listed no files.
pub(crate) fn storage_reading(
    s: &crate::SnapshotDraft,
    findings: &[crate::Finding],
    access: culprit_model::EngineAccess,
) -> Option<culprit_model::finding::StorageReading> {
    s.pressure.as_ref().filter(|pressure| !pressure.files.is_empty())?;
    Some(readings(s, access).storage_reading(&finding_evidence(findings)))
}

/// The plan changes the database-time tile will list, for the report's summary.
pub(crate) fn new_plans(
    s: &crate::SnapshotDraft,
    access: culprit_model::EngineAccess,
) -> Vec<culprit_model::finding::NewPlan> {
    let queries = readings(s, access).queries(s.workload.as_ref(), workload_absence_problem(s).is_none());
    culprit_checks::views::dashboard::database_time::new_plans(&queries)
}

pub fn dashboard_in(source: &crate::ResolvedReport<'_>) -> Dashboard {
    dashboard_with_plans(source, source.snapshot().plans())
}

fn dashboard_with_plans(
    source: &crate::ResolvedReport<'_>,
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> Dashboard {
    let report = source.wire();
    let engine = source.snapshot().access();
    let policies = source.policies();
    let advice = super::advisor::index_advice_with(source, plans);
    let owner = engine.resolved();
    let s = &report.snapshot;
    let findings = finding_evidence(&report.findings);
    let observed =
        crate::engines::OperationalDashboard { source: source.snapshot(), readings: readings(s, engine), findings };
    let queries = observed.readings.queries(s.workload.as_ref(), workload_absence_problem(s).is_none());
    let plans = portable_plans::plans(&queries, plans, policies.short_plan_rule_labels_for(owner), |query, input| {
        crate::analysis::plan_advice::query_plan_insights_with_policies(s, query, input, Some(engine), policies)
    });
    let assessment = DashboardAnalysis { findings: &observed.findings, plans, indexes: advice };
    let sections = crate::native_spec(owner).sections();
    Dashboard::worded(|| {
        DashboardReport {
            readings: readings(s, engine),
            report_id: &s.id,
            connection: &s.connection,
            environment: s.environment,
            taken_at: &s.taken_at,
            storage: culprit_model::resources::StorageIdentities::new(&s.server.database, s.redaction_stamps.as_ref()),
            deadlocks: s.deadlocks.as_ref(),
            waits: source.snapshot().waits(),
            locked: report
                .locked
                .iter()
                .map(|l| LockedCheckSummary { title: &l.check.title, missing: &l.missing })
                .collect(),
            connection_details: policies.connection_detail_signals_for(owner),
        }
        .render(
            &assessment,
            sections.operational_dashboard(&observed),
            &queries,
            report.findings.iter().map(|finding| &finding.base),
            s.log_failures().map(|failure| failure.count),
        )
    })
}

fn live_input(live: &LiveState) -> portable_now::LiveStateInput<'_, crate::blocking::NativeLockEvidence> {
    portable_now::LiveStateInput {
        taken_at: &live.taken_at,
        notes: &live.notes,
        sessions: &live.sessions,
        chains: live.blocking.as_ref().map_or(&[], |blocking| blocking.chains.as_slice()),
        waiting: live.waiting(),
        blocking_incomplete: live.blocking_incomplete(),
    }
}

/// Sessions right now: blocking first, then an idle open transaction, then what runs.
pub fn now(profile: &Profile, live: &LiveState) -> Tile {
    portable_now::now(profile, live_input(live))
}

/// Apply the recorded session and blocking evidence from this live read.
pub fn with_now(profile: &Profile, d: &mut Dashboard, live: &LiveState) {
    portable_now::with_now(profile, d, live_input(live));
}

/// One shared projection for desktop polling, CLI reads and offline/demo consumers.
pub fn refresh(
    profile: &Profile,
    mut dashboard: Dashboard,
    result: culprit_model::error::Result<LiveState>,
) -> crate::DashboardLive {
    let (live, error) = match result {
        Ok(live) => {
            with_now(profile, &mut dashboard, &live);
            (Some(live), None)
        }
        Err(error) => {
            portable_now::without_now(&mut dashboard, &error.message);
            (None, Some(error))
        }
    };
    crate::DashboardLive { dashboard, live, error }
}

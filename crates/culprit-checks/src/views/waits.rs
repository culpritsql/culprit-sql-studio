//! Waits, explained: each category of waiting in plain words, what the numbers say about this database, and the queries
//! behind it. Pure; the same report for SQL Server, PostgreSQL and MySQL, honest about what each engine measures.

use std::collections::BTreeMap;

use crate::checks::pressure::kit;
use culprit_check_kit::Scan;
use culprit_core::engines::WaitPolicyPeriod;
use culprit_core::waits::{category_info_in, category_key};
use culprit_core::{ActivityReport, QueryStat, SnapshotDraft as Snapshot, WaitCategory, WaitQuery, WaitsReport};
use culprit_model::{
    Engine, ServerInfo,
    resources::Pressure,
    waits::{WaitClass, WaitStat},
    workload::Workload,
};
use culprit_model::{WaitScope, format, t};

use crate::support::setting_change_in;

/// Queries listed per category.
const MAX_QUERIES: usize = 12;
/// Internal list selection only; native aggregate and query-attributed populations need not be comparable.
const MIN_QUERY_WEIGHT: f64 = 0.005;
/// "Big result sets" for the network explanation.
const BIG_RESULT_ROWS: f64 = 10_000.0;

pub fn explain_in(snapshot: &Snapshot, engine: culprit_core::EngineAccess) -> Option<WaitsReport> {
    explain_with(snapshot, engine.resolved()?, engine.profile())
}

pub(crate) fn explain_with(
    snapshot: &Snapshot,
    engine: culprit_core::ResolvedEngine,
    profile: &culprit_core::Profile,
) -> Option<WaitsReport> {
    let WaitTotals { categories: totals, measured, total } = wait_totals(
        snapshot
            .waits
            .iter()
            .map(|wait| (wait.measured_wait_ms(), category_key(&wait.category), wait.wait_type.as_deref())),
    );
    let period = WaitPolicyPeriod {
        server: profile.server_policy(&snapshot.server),
        workload_hours: snapshot.workload.as_ref().and_then(culprit_core::Workload::measurement_hours),
        uptime_hours: snapshot.pressure.as_ref().and_then(|pressure| pressure.uptime_hours),
    };
    // Plans Culprit (or a person) asked for are not part of the application's workload.
    let application_queries = || crate::support::app_queries_with_profile(snapshot, profile);
    let has_attribution =
        application_queries().any(|q| q.waits.iter().any(|wait| wait.measured_wait_ms().is_some_and(|ms| ms > 0.0)));
    let (scope, source) = profile.wait_report_scope_and_source(period, has_attribution);
    let queries: Vec<&QueryStat> =
        application_queries().filter(|q| !q.text.trim_start().to_ascii_uppercase().starts_with("EXPLAIN")).collect();
    let attributed: BTreeMap<&'static str, Vec<(&QueryStat, f64)>> = attribute(&queries);
    let activity = activity(snapshot, profile);
    if measured <= 0.0 && attributed.is_empty() {
        let activity = activity?;
        return Some(WaitsReport {
            engine: engine.id(),
            scope: WaitScope::Sampled,
            source: t!(
                "view.waits.source.sampled",
                source = &activity.period.source,
                first = activity.period.first_sample.clone().unwrap_or_else(|| t!("view.waits.source.unavailable")),
                last = activity.period.last_sample.clone().unwrap_or_else(|| t!("view.waits.source.unavailable"))
            ),
            total_ms: None,
            categories: vec![],
            notes: activity.period.notes.iter().map(ToString::to_string).collect(),
            activity: Some(activity),
        });
    }

    let mut categories: Vec<WaitCategory> = totals
        .iter()
        .filter(|(_, (ms, _))| *ms > 0.0)
        .map(|(key, (ms, types))| {
            let (label, meaning) = category_info_in(key, profile);
            let top_wait = types.iter().max_by(|a, b| a.1.total_cmp(b.1)).map(|(t, _)| t.clone());
            let contributors = attributed.get(key).map(Vec::as_slice).unwrap_or(&[]);
            let mechanisms = mechanisms(snapshot, key, engine);
            let mut category = WaitCategory {
                mechanisms,
                key: key.to_string(),
                label: label.to_string(),
                wait_ms: *ms,
                share: if measured > 0.0 { ms / measured } else { 0.0 },
                top_wait,
                meaning,
                detail: None,
                queries: Vec::new(),
                attribution: None,
            };
            fill_queries(&mut category, contributors);
            category.detail = if category.mechanisms.is_empty() {
                detail(snapshot, &category, contributors)
            } else {
                Some(t!(
                    "view.waits.mechanisms",
                    mechanisms = category
                        .mechanisms
                        .iter()
                        .map(|row| format!("{} ({})", row.label, row.native_types.join(", ")))
                        .collect::<Vec<_>>()
                        .join("; ")
                ))
            };
            if category.queries.is_empty() {
                category.attribution =
                    Some(profile.wait_not_per_statement(profile.server_policy(&snapshot.server), key));
            }
            category
        })
        .collect();
    categories.sort_by(|a, b| b.wait_ms.total_cmp(&a.wait_ms));

    let mut notes = vec![t!("view.waits.note.accumulated_totals")];
    if !attributed.is_empty() {
        notes.push(t!("view.waits.note.independent_totals"));
    }
    if queries.iter().any(|query| {
        query.waits.iter().any(|wait| wait.measured_wait_ms().is_some_and(|ms| ms > 0.0))
            && !query.waits_coverage.as_ref().is_some_and(|coverage| coverage.complete && coverage.is_valid())
    }) {
        notes.push(t!("view.waits.note.observed_attribution"));
    }
    let timing_off = match snapshot.setting("track_io_timing") {
        Some(s) => !matches!(s.value.trim().to_ascii_lowercase().as_str(), "on" | "true" | "1"),
        None => !snapshot.waits.iter().any(|w| category_key(&w.category) == "io" && w.measured_wait_ms().is_some()),
    };
    let io_timing_change = timing_off.then(|| setting_change_in(&snapshot.server, "track_io_timing", "on", profile));
    notes.extend(culprit_core::native_spec(engine).wait_report_notes(snapshot, scope, io_timing_change.as_ref()));
    Some(WaitsReport { engine: engine.id(), scope, source, total_ms: total, categories, notes, activity })
}

type CategoryTotals = BTreeMap<&'static str, (f64, BTreeMap<String, f64>)>;

struct WaitTotals {
    categories: CategoryTotals,
    measured: f64,
    total: Option<f64>,
}

fn observed_ms(wait: &WaitStat) -> Option<f64> {
    wait.wait_ms.filter(|ms| ms.is_finite() && *ms >= 0.0)
}

fn class_key(wait: &WaitStat) -> &'static str {
    wait.category.map_or("other", WaitClass::key)
}

fn wait_totals<'a>(rows: impl Iterator<Item = (Option<f64>, &'static str, Option<&'a str>)>) -> WaitTotals {
    let mut categories = CategoryTotals::new();
    let mut all_measured = true;
    for (duration, key, native) in rows {
        let Some(ms) = duration else {
            all_measured = false;
            continue;
        };
        let (total, types) = categories.entry(key).or_default();
        *total += ms;
        if let Some(native) = native {
            *types.entry(native.to_owned()).or_default() += ms;
        }
    }
    let measured: f64 = categories.values().map(|(ms, _)| ms).sum();
    let total = (!categories.is_empty() && all_measured && measured.is_finite()).then_some(measured);
    WaitTotals { categories, measured, total }
}

fn mechanisms(
    snapshot: &Snapshot,
    category: &str,
    engine: culprit_core::ResolvedEngine,
) -> Vec<culprit_core::waits::WaitMechanismSummary> {
    let mut summaries =
        BTreeMap::<culprit_core::telemetry::WaitMechanism, culprit_core::waits::WaitMechanismSummary>::new();
    for wait in snapshot.waits.iter().filter(|wait| category_key(&wait.category) == category) {
        let Some(mechanism) = wait.mechanism else { continue };
        let Some(native_type) = wait.wait_type.as_deref() else { continue };
        let Some(ms) = wait.measured_wait_ms().filter(|ms| *ms > 0.0) else { continue };
        if mechanism.class().key() != category
            || culprit_core::native_spec(engine).native_wait_mechanism(native_type) != Some(mechanism)
        {
            continue;
        }
        let row = summaries.entry(mechanism).or_insert_with(|| culprit_core::waits::WaitMechanismSummary {
            mechanism,
            label: mechanism.label(),
            native_types: vec![],
            wait_ms: 0.0,
        });
        let total = row.wait_ms + ms;
        if !total.is_finite() {
            continue;
        }
        row.wait_ms = total;
        if !row.native_types.iter().any(|value| value == native_type) {
            row.native_types.push(native_type.into());
        }
    }
    let mut result: Vec<_> = summaries.into_values().collect();
    for row in &mut result {
        row.native_types.sort();
    }
    result.sort_by(|left, right| {
        right.wait_ms.total_cmp(&left.wait_ms).then_with(|| left.mechanism.cmp(&right.mechanism))
    });
    result
}

fn activity(snapshot: &Snapshot, profile: &culprit_core::Profile) -> Option<ActivityReport> {
    crate::views::yugabyte::activity(snapshot, profile)
}

/// Independent category totals and statement evidence, with the admitted owner for the window policy.
/// Native activity and mechanism commentary remain above this input.
/// The portable wait view can state scope and source without native mechanism commentary.
pub struct WaitBasis {
    pub scope: WaitScope,
    pub source: String,
    /// Missing timings are distinct from a measured zero.
    pub total_ms: Option<f64>,
}

pub fn basis_from_scan(scan: &Scan<'_>) -> WaitBasis {
    let input = WaitInput::from_scan(scan);
    let (scope, source) = input.scope_and_source();
    WaitBasis { scope, source, total_ms: input.total_ms() }
}

pub(crate) struct WaitInput<'s> {
    engine: Engine,
    server: &'s ServerInfo,
    waits: &'s [WaitStat],
    workload: Option<&'s Workload>,
    pressure: Option<&'s Pressure>,
}

impl<'s> WaitInput<'s> {
    pub(crate) fn from_scan(scan: &Scan<'s>) -> Self {
        let fields = scan.base().fields();
        Self {
            engine: scan.engine(),
            server: scan.server(),
            waits: &fields.waits,
            workload: fields.workload.as_ref(),
            pressure: fields.pressure.as_ref(),
        }
    }

    pub(crate) fn total_ms(&self) -> Option<f64> {
        wait_totals(self.waits.iter().map(|wait| (observed_ms(wait), class_key(wait), wait.wait_type.as_deref()))).total
    }

    fn application_queries(&self) -> impl Iterator<Item = &'s culprit_model::workload::QueryStat> {
        let engine = self.engine;
        self.workload.into_iter().flat_map(move |workload| kit::app_queries(workload, engine))
    }

    pub(crate) fn scope_and_source(&self) -> (WaitScope, String) {
        let attributed =
            self.application_queries().any(|q| q.waits.iter().any(|wait| observed_ms(wait).is_some_and(|ms| ms > 0.0)));
        let profile = self.engine.spec();
        let period = WaitPolicyPeriod {
            server: profile.server_policy(self.server),
            workload_hours: self.workload.and_then(Workload::measurement_hours),
            uptime_hours: self.pressure.and_then(|pressure| pressure.uptime_hours),
        };
        profile.wait_report_scope_and_source(period, attributed)
    }
}

/// Each query's wait time per shared category key.
fn attribute<'a>(queries: &[&'a QueryStat]) -> BTreeMap<&'static str, Vec<(&'a QueryStat, f64)>> {
    let mut out: BTreeMap<&'static str, Vec<(&QueryStat, f64)>> = BTreeMap::new();
    for q in queries {
        let mut per_key: BTreeMap<&'static str, f64> = BTreeMap::new();
        for w in &q.waits {
            if let Some(ms) = w.measured_wait_ms() {
                *per_key.entry(category_key(&w.category)).or_default() += ms;
            }
        }
        for (key, ms) in per_key {
            if ms > 0.0 {
                out.entry(key).or_default().push((*q, ms));
            }
        }
    }
    for list in out.values_mut() {
        list.sort_by(|a, b| b.1.total_cmp(&a.1));
    }
    out
}

fn fill_queries(category: &mut WaitCategory, contributors: &[(&QueryStat, f64)]) {
    let attributed: f64 = contributors.iter().map(|(_, ms)| ms).sum();
    // This ratio only selects a bounded list. It establishes no relationship to an independently captured category.
    category.queries = contributors
        .iter()
        .enumerate()
        .filter(|(i, (_, ms))| *i == 0 || attributed <= 0.0 || ms / attributed >= MIN_QUERY_WEIGHT)
        .map(|(_, c)| c)
        .take(MAX_QUERIES)
        .map(|(q, ms)| WaitQuery {
            id: q.id.clone(),
            text: one_line(&q.text, 160),
            wait_ms: *ms,
            mean_recorded_ms: mean_recorded_ms(*ms, q.executions),
            executions: q.executions,
            rows_per_run: q.rows.filter(|_| q.executions > 0.0).map(|r| r / q.executions),
        })
        .collect();
}

fn mean_recorded_ms(recorded_ms: f64, executions: f64) -> Option<f64> {
    if !executions.is_finite() || executions <= 0.0 {
        return None;
    }
    let mean = recorded_ms / executions;
    (mean.is_finite() && mean >= 0.0).then_some(mean)
}

/// One sentence about what this database's numbers say for the category.
fn detail(snapshot: &Snapshot, category: &WaitCategory, contributors: &[(&QueryStat, f64)]) -> Option<String> {
    let top = category.queries.first();
    // Native query and category totals retain their independent populations; only exact observed time is stated.
    let query = |q: &WaitQuery| capitalize(&handle(snapshot, &q.id));
    let time = |q: &WaitQuery| format::duration(q.wait_ms);
    match category.key.as_str() {
        "network" => {
            let big: Vec<f64> =
                category.queries.iter().filter_map(|q| q.rows_per_run).filter(|r| *r >= BIG_RESULT_ROWS).collect();
            match (big.len(), top) {
                (0, Some(q)) => Some(t!(
                    "view.waits.detail.rows_per_call",
                    query = query(q),
                    time = time(q),
                    rows = q.rows_per_run.map(format::count).unwrap_or_else(|| "?".into())
                )),
                (n, _) if n > 0 => {
                    let smallest = big.iter().cloned().fold(f64::INFINITY, f64::min);
                    Some(t!(
                        "view.waits.detail.big_results",
                        n = n,
                        count = n.to_string(),
                        rows = format::count(smallest)
                    ))
                }
                _ => None,
            }
        }
        "lock" => top.map(|q| t!("view.waits.detail.lock", query = query(q), time = time(q))),
        "memory" => top
            .map(|q| t!("view.waits.detail.recorded_time", query = query(q), time = time(q)))
            .or_else(|| pending_grants(snapshot)),
        "io" => top.map(|q| {
            let reads = contributors
                .iter()
                .find(|(s, _)| s.id == q.id)
                .and_then(|(s, _)| (s.executions > 0.0).then(|| s.physical_reads.map(|p| p / s.executions)).flatten());
            match reads {
                Some(r) if r >= 1.0 => {
                    t!("view.waits.detail.disk_reads", query = query(q), time = time(q), pages = format::count(r))
                }
                _ => t!("view.waits.detail.recorded_time", query = query(q), time = time(q)),
            }
        }),
        "parallelism" => top.map(|q| t!("view.waits.detail.parallelism", query = query(q), time = time(q))),
        "compilation" => match top {
            Some(q) => Some(t!("view.waits.detail.recorded_time", query = query(q), time = time(q))),
            None => Some(t!("view.waits.detail.compiling")),
        },
        _ => top.map(|q| t!("view.waits.detail.recorded_time", query = query(q), time = time(q))),
    }
}

fn pending_grants(snapshot: &Snapshot) -> Option<String> {
    let pending = snapshot.pressure.as_ref()?.signal(culprit_core::signal_id::MEMORY_GRANTS_PENDING)?.value;
    (pending > 0.0).then(|| t!("view.waits.detail.grants_pending", n = pending, count = format::count(pending)))
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
}

fn handle(snapshot: &Snapshot, id: &str) -> String {
    snapshot
        .workload
        .as_ref()
        .and_then(|w| w.query(id))
        .map(crate::support::query_handle)
        .unwrap_or_else(|| t!("view.waits.query", id = id))
}

fn one_line(text: &str, max: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        return flat;
    }
    let cut: String = flat.chars().take(max - 1).collect();
    format!("{}…", cut.trim_end())
}

#[cfg(test)]
pub(crate) use tests::snapshot_with;

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::EngineId;

    /// Fixture snapshots for tests, one per engine.
    pub(crate) fn snapshot_with(engine: EngineId) -> Snapshot {
        let text = match engine.as_str() {
            "mssql" => include_str!("../../../../fixtures/mssql-demo.json"),
            "postgres" => include_str!("../../../../fixtures/postgres-demo.json"),
            "mysql" => include_str!("../../../../fixtures/mysql-demo.json"),
            "sqlite" | "clickhouse" => panic!("no sampled waits fixture for {engine:?}"),
            "yugabyte" => include_str!("../../../../fixtures/yugabyte-demo.json"),
            _ => unreachable!("fixture requires a built-in engine"),
        };
        let mut snapshot: Snapshot = serde_json::from_str(text).expect("fixture is a snapshot");
        if let Some(w) = snapshot.workload.as_mut() {
            for query in &mut w.queries {
                query.waits.clear();
                query.waits_coverage = None;
            }
        }
        snapshot
    }

    fn wait(category: &str, wait_type: &str, ms: f64) -> culprit_core::WaitStat {
        culprit_core::WaitStat {
            mechanism: None,
            category: category.into(),
            wait_type: Some(wait_type.into()),
            wait_ms: Some(ms),
            tasks: None,
        }
    }

    fn sampled_activity() -> Snapshot {
        let mut snapshot = snapshot_with(culprit_core::engine_ids::YUGABYTE);
        snapshot.waits.clear();
        let query = snapshot.queries()[0].id.clone();
        culprit_core::facts::yugabyte::set_activity_history(
            &mut snapshot,
            Some(culprit_core::ActivityHistory {
                period: culprit_core::ActivityPeriod {
                    source: culprit_core::LocalizedText::raw("Native recorded activity"),
                    requested_start: "2026-10-01T00:00:00Z".into(),
                    requested_end: "2026-10-08T00:00:00Z".into(),
                    first_sample: Some("2026-10-07T00:00:00Z".into()),
                    last_sample: Some("2026-10-08T00:00:00Z".into()),
                    scope: culprit_core::CounterScope::Node,
                    nodes: vec!["recorded-node".into()],
                    observations: 999.0,
                    weighted_observations: 999.0,
                    partial: false,
                    notes: vec![culprit_core::LocalizedText::raw("Weights are independent of elapsed query time")],
                },
                events: [
                    ("cpu", "YSQL", "OnCpu_Active", 1.0),
                    ("rpc", "YSQL", "TableRead", 3.0),
                    ("storage", "TServer", "RocksDB_ReadBlockFromFile", 2.0),
                ]
                .into_iter()
                .map(|(category, component, event, weight)| culprit_core::ActivityEvent {
                    category: WaitClass::ALL
                        .iter()
                        .copied()
                        .find(|class| Some(class.key()) == culprit_core::waits::known_category_key(category)),
                    component: component.into(),
                    wait_event: event.into(),
                    query_id: Some(query.clone()),
                    node: Some("recorded-node".into()),
                    observations: 1.0,
                    weighted_observations: weight,
                })
                .collect(),
            }),
        );
        snapshot
    }

    #[test]
    fn unknown_waits_are_neither_a_measured_zero_nor_a_complete_total() {
        let zero = wait("network", "sample", 0.0);
        let unknown = culprit_core::WaitStat { wait_ms: None, ..zero.clone() };
        let positive = wait("network", "sample", 50.0);
        let totals = |rows: &[culprit_core::WaitStat]| {
            wait_totals(
                rows.iter()
                    .map(|wait| (wait.measured_wait_ms(), category_key(&wait.category), wait.wait_type.as_deref())),
            )
        };
        assert_eq!(totals(&[zero]).total, Some(0.0));
        assert_eq!(totals(std::slice::from_ref(&unknown)).total, None);
        let partial = totals(&[unknown, positive]);
        assert_eq!(partial.total, None);
        assert_eq!(partial.measured, 50.0);
    }

    #[test]
    fn activity_weights_never_become_query_time_or_borrow_the_workload_period() {
        let mut snapshot = sampled_activity();
        let report = {
            let snapshot: &culprit_core::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
        }
        .unwrap();
        assert!(report.total_ms.is_none() && report.categories.is_empty());
        assert_eq!(report.scope, WaitScope::Sampled);
        let activity = report.activity.unwrap();
        assert_eq!(activity.period.observations, 3.0);
        assert_eq!(activity.period.weighted_observations, 6.0);
        assert_eq!(activity.categories[0].key, "rpc");
        assert_eq!(activity.categories[0].share, 0.5);
        assert_eq!(activity.categories[0].events[0].node.as_deref(), Some("recorded-node"));
        assert_eq!(activity.categories[0].queries[0].share_of_category, 1.0);
        let workload = snapshot.workload.as_mut().unwrap();
        workload.window_hours = Some(9_000.0);
        workload.total_time_ms *= 100_000.0;
        for q in &mut workload.queries {
            q.executions *= 100_000.0;
            q.mean_time_ms *= 100_000.0;
        }
        assert_eq!(
            activity,
            {
                let snapshot: &culprit_core::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
            }
            .unwrap()
            .activity
            .unwrap()
        );
        let encoded = serde_json::to_value(&activity).unwrap();
        let query = &encoded["categories"][0]["queries"][0];
        assert!(query.get("share_of_query").is_none() && query.get("executions").is_none());
    }

    #[test]
    fn malformed_activity_is_partial_and_sample_shares_never_grade_resource_pressure() {
        let mut snapshot = sampled_activity();
        let history = culprit_core::facts::yugabyte::activity_history_mut(&mut snapshot).unwrap();
        let mut invalid = history.events[0].clone();
        invalid.weighted_observations = f64::INFINITY;
        history.events.push(invalid);
        history.events[0].category = "lock".into();
        history.events[0].weighted_observations = 1e12;
        let activity = {
            let snapshot: &culprit_core::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
        }
        .unwrap()
        .activity
        .unwrap();
        assert!(activity.period.partial && activity.period.weighted_observations.is_finite());
        let report = {
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let dashboard = {
            let report: &culprit_core::Report = &report;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::dashboard_in(
                report,
                culprit_core::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        let tile = dashboard.tiles.iter().find(|t| t.key == culprit_core::TileKey::Waits).unwrap();
        assert_eq!(tile.status, culprit_core::TileStatus::Info);
        assert!(tile.takeaway.contains("sample weight"));
    }

    #[test]
    fn zero_statement_waits_do_not_relabel_server_totals_as_a_query_store_window() {
        let mut snapshot = snapshot_with(culprit_core::engine_ids::MSSQL);
        snapshot.waits = vec![wait("Memory", "RESOURCE_SEMAPHORE", 600_000.0)];
        snapshot.workload.as_mut().unwrap().queries[0].waits = vec![wait("Lock", "Lock", 0.0)];
        let report = {
            let snapshot: &culprit_core::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
        }
        .unwrap();
        assert_eq!(report.scope, WaitScope::SinceStartup);
        assert!(report.source.starts_with("Server totals"));
    }

    #[test]
    fn accumulated_waits_above_elapsed_keep_exact_totals_and_a_named_average_on_every_engine() {
        for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
            let mut snapshot = snapshot_with(culprit_core::engine_ids::MSSQL);
            snapshot.server.engine = engine.clone();
            snapshot.waits = vec![wait("Lock", "native-lock", 6_000.0)];
            let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
            query.executions = 2.0;
            query.total_time_ms = 1_000.0;
            query.waits = snapshot.waits.clone();
            query.waits_coverage = Some(culprit_core::QueryWaitCoverage {
                classes: vec![culprit_core::telemetry::WaitClass::Lock],
                complete: true,
            });
            let report = {
                let snapshot: &culprit_core::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
            }
            .unwrap();
            assert_eq!(report.total_ms, Some(6_000.0), "{engine:?}");
            let category = &report.categories[0];
            assert_eq!((category.wait_ms, category.share), (6_000.0, 1.0));
            let row = &category.queries[0];
            assert_eq!((row.wait_ms, row.mean_recorded_ms), (6_000.0, Some(3_000.0)));
            let fields = serde_json::to_value(row).unwrap();
            assert!(fields.get("share_of_query").is_none() && fields.get("share_of_category").is_none());
            assert!(report.notes.iter().any(|note| note.contains("parallel workers")));
        }
    }

    #[test]
    fn observed_partial_attribution_keeps_positives_without_asserting_absent_classes_are_zero() {
        for coverage in [
            None,
            Some(culprit_core::QueryWaitCoverage {
                classes: vec![culprit_core::telemetry::WaitClass::Lock],
                complete: false,
            }),
        ] {
            let mut snapshot = snapshot_with(culprit_core::engine_ids::MSSQL);
            snapshot.waits = vec![wait("Lock", "native-lock", 6_000.0)];
            let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
            query.waits = snapshot.waits.clone();
            query.waits_coverage = coverage;
            let report = {
                let snapshot: &culprit_core::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
            }
            .unwrap();
            assert_eq!(report.categories.len(), 1);
            assert_eq!(report.categories[0].queries.len(), 1);
            assert_eq!(report.categories[0].queries[0].wait_ms, 6_000.0);
            assert!(report.notes.iter().any(|note| note.contains("not measured zeroes")), "{:?}", report.notes);
        }
    }

    #[test]
    fn unknown_execution_denominators_never_turn_a_total_into_a_per_execution_average() {
        for executions in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::MIN_POSITIVE] {
            assert_eq!(mean_recorded_ms(6_000.0, executions), None);
        }
        let mut snapshot = snapshot_with(culprit_core::engine_ids::MSSQL);
        snapshot.waits = vec![wait("Lock", "native-lock", 6_000.0)];
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        query.executions = 0.0;
        query.waits = snapshot.waits.clone();
        let report = {
            let snapshot: &culprit_core::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
        }
        .unwrap();
        let row = &report.categories[0].queries[0];
        assert_eq!(row.wait_ms, 6_000.0);
        assert_eq!(row.mean_recorded_ms, None);
    }

    #[test]
    fn postgres_native_io_never_becomes_cpu_or_an_elapsed_residual() {
        let mut snapshot = snapshot_with(culprit_core::engine_ids::POSTGRES);
        snapshot.waits = vec![wait("IO", "data files", 6_000.0)];
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        query.executions = 2.0;
        query.total_time_ms = 1_000.0;
        query.cpu_time_ms = None;
        query.waits = snapshot.waits.clone();
        let report = {
            let snapshot: &culprit_core::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
        }
        .unwrap();
        assert_eq!(report.total_ms, Some(6_000.0));
        assert_eq!(report.categories.len(), 1);
        assert!(!report.categories.iter().any(|category| category.key == "cpu" || category.key == "other"));
        let io = report.categories.iter().find(|category| category.key == "io").unwrap();
        assert_eq!(io.queries[0].mean_recorded_ms, Some(3_000.0));
        assert_eq!(snapshot.queries()[0].cpu_time_ms, None);
    }

    #[test]
    fn native_category_and_query_totals_keep_independent_populations_without_an_inferred_contribution() {
        let mut snapshot = snapshot_with(culprit_core::engine_ids::MSSQL);
        snapshot.waits = vec![wait("Parallelism", "native-workers", 17_700.0)];
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        query.executions = 2.0;
        query.waits = vec![wait("Parallelism", "native-workers", 120_000.0)];
        let report = {
            let snapshot: &culprit_core::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
        }
        .unwrap();
        assert_eq!(report.total_ms, Some(17_700.0));
        let category = &report.categories[0];
        assert_eq!(category.wait_ms, 17_700.0);
        assert_eq!(category.queries[0].wait_ms, 120_000.0);
        assert_eq!(category.queries[0].mean_recorded_ms, Some(60_000.0));
        let detail = category.detail.as_deref().unwrap();
        assert!(detail.contains("recorded 2 min"), "{detail}");
        assert!(!detail.contains('%') && !detail.contains("accounts for"), "{detail}");
        assert!(report.notes.iter().any(|note| note.contains("different populations")));
    }

    #[test]
    fn categories_carry_queries_and_plain_detail() {
        let mut snapshot = snapshot_with(culprit_core::engine_ids::MSSQL);
        snapshot.waits =
            vec![wait("Network", "Network IO", 600.0), wait("Lock", "Lock", 300.0), wait("CPU", "CPU", 100.0)];
        let w = snapshot.workload.as_mut().unwrap();
        w.queries[0].rows = Some(w.queries[0].executions * 80_000.0);
        w.queries[0].waits = vec![wait("Network", "Network IO", 500.0)];
        w.queries[1].waits = vec![wait("Lock", "Lock", 300.0), wait("Network", "Network IO", 100.0)];
        let report = {
            let snapshot: &culprit_core::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
        }
        .unwrap();
        assert_eq!(report.scope, WaitScope::Window);
        assert_eq!(report.categories[0].key, "network");
        assert_eq!(report.categories[0].label, "Sending results");
        assert_eq!(report.categories[0].queries.len(), 2);
        assert_eq!(report.categories[0].queries[0].wait_ms, 500.0);
        assert!(
            report.categories[0].detail.as_deref().unwrap().contains("80K+ rows per call"),
            "{:?}",
            report.categories[0].detail
        );
        assert!(
            report.categories[1]
                .detail
                .as_deref()
                .unwrap()
                .contains("capture the blocked request, native resource and holder")
        );
        assert!(report.categories[2].attribution.is_some(), "CPU has no attributed queries");
    }

    #[test]
    fn mysql_and_postgres_say_what_they_cannot_measure() {
        let mut mysql = snapshot_with(culprit_core::engine_ids::MYSQL);
        mysql.waits = vec![
            wait("Table IO", "wait/io/table/sql/handler", 900.0),
            wait("Lock", "wait/lock/table/sql/handler", 100.0),
        ];
        mysql.workload.as_mut().unwrap().queries[0].waits = vec![wait("Lock", "Lock", 80.0)];
        let report = {
            let snapshot: &culprit_core::SnapshotDraft = &mysql;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
        }
        .unwrap();
        assert_eq!(report.scope, WaitScope::SinceStartup);
        let rows = report.categories.iter().find(|c| c.key == "rows").unwrap();
        assert!(rows.queries.is_empty() && rows.attribution.as_deref().unwrap().contains("server-wide"));
        let lock = report.categories.iter().find(|c| c.key == "lock").unwrap();
        assert_eq!(lock.queries.len(), 1);

        let mut pg = snapshot_with(culprit_core::engine_ids::POSTGRES);
        pg.waits = vec![wait("Other", "statement time", 1000.0)];
        pg.settings.retain(|s| s.name != "track_io_timing");
        let report = {
            let snapshot: &culprit_core::SnapshotDraft = &pg;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
        }
        .unwrap();
        assert_eq!(report.scope, WaitScope::Statements);
        assert!(report.notes.iter().any(|n| n.contains("track_io_timing")));
    }

    // C19: the note follows the setting. A cached database with timing on reads nothing from disk, which is no reason
    // to ask for timing; with it off, the advice is worded where the server runs.
    #[test]
    fn the_io_timing_note_follows_the_setting() {
        let mut pg = snapshot_with(culprit_core::engine_ids::POSTGRES);
        pg.waits = vec![wait("Other", "statement time", 1000.0)];
        assert!(
            !{
                let snapshot: &culprit_core::SnapshotDraft = &pg;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
            }
            .unwrap()
            .notes
            .iter()
            .any(|n| n.contains("track_io_timing")),
            "it is on in the demo"
        );
        for s in pg.settings.iter_mut().filter(|s| s.name == "track_io_timing") {
            s.value = "off".into();
        }
        {
            let server = &mut pg.server;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
            let owner = roster.require(&server.engine).unwrap();
            server.set_platform_in(Some(culprit_core::Platform::AmazonRds), owner).unwrap()
        };
        let notes = {
            let snapshot: &culprit_core::SnapshotDraft = &pg;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
        }
        .unwrap()
        .notes;
        let note = notes.iter().find(|n| n.contains("track_io_timing")).unwrap();
        assert!(note.contains("DB parameter group") && !note.contains("ALTER SYSTEM"), "{note}");
    }

    // C19: wait capture is suggested only where it exists: Query Store on, SQL Server 2017 or later.
    #[test]
    fn wait_capture_is_suggested_only_where_it_exists() {
        let mut s = snapshot_with(culprit_core::engine_ids::MSSQL);
        s.waits = vec![wait("CPU", "SOS_SCHEDULER_YIELD", 100.0)];
        let set = |s: &mut Snapshot, name: &str, value: &str| {
            for x in s.settings.iter_mut().filter(|x| x.name == name) {
                x.value = value.into();
            }
        };
        set(&mut s, "query_store_options.wait_stats_capture_mode_desc", "OFF");
        let note = |s: &Snapshot| {
            {
                let snapshot: &culprit_core::SnapshotDraft = s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
            }
            .unwrap()
            .notes
            .join(" ")
        };
        assert!(note(&s).contains("WAIT_STATS_CAPTURE_MODE = ON"));
        set(&mut s, "query_store_options.actual_state_desc", "READ_CAPTURE_SECONDARY");
        set(&mut s, "query_store_options.wait_stats_capture_mode_desc", "ON");
        assert!(
            !note(&s).contains("ALTER DATABASE"),
            "a valid secondary mode must not be treated as Query Store being off"
        );
        set(&mut s, "query_store_options.wait_stats_capture_mode_desc", "OFF");
        assert!(!note(&s).contains("ALTER DATABASE"));
        assert!(note(&s).contains(&t!("common.query_store.primary_configuration")));
        set(&mut s, "query_store_options.actual_state_desc", "OFF");
        assert!(note(&s).contains("Query Store is off"), "{}", note(&s));
        s.server.version = "13.0.6300.2".into();
        s.server.product = "SQL Server 2016".into();
        let text = note(&s);
        assert!(
            text.contains("SQL Server 2016 doesn't record waits per query")
                && !text.contains("WAIT_STATS_CAPTURE_MODE"),
            "{text}"
        );
    }

    // C19: SQL Server's Memory category holds allocations as well as grants; worker admission is separate from CPU.
    #[test]
    fn category_labels_say_what_they_hold() {
        let (label, meaning) = {
            let engine_id = culprit_core::engine_ids::MSSQL;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            culprit_core::waits::category_info_in("memory", owner.spec())
        };
        assert_eq!(label, "Memory");
        assert!(meaning.contains("RESOURCE_SEMAPHORE") && meaning.contains("CMEMTHREAD"));
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            let profile = owner.spec();
            assert!(!culprit_core::waits::category_info_in("cpu", profile).1.contains("THREADPOOL"));
            let (label, meaning) = culprit_core::waits::category_info_in("workers", profile);
            assert_eq!(label, "Execution workers");
            if owner.id() == culprit_core::engine_ids::CLICKHOUSE {
                assert_eq!(meaning, t!("core.engines.clickhouse.waits"));
            } else {
                assert!(meaning.contains("execution worker") && meaning.contains("CPU"));
            }
        }
    }

    #[test]
    fn nothing_to_explain_is_none() {
        let mut snapshot = snapshot_with(culprit_core::engine_ids::MSSQL);
        snapshot.waits.clear();
        assert!(
            {
                let snapshot: &culprit_core::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
            }
            .is_none()
        );
    }
}

#[cfg(test)]
mod log_governance_tests {
    use super::*;

    #[test]
    fn historical_reasons_remain_independent_from_current_components_and_generic_log_storage() {
        let mut snapshot = snapshot_with(culprit_core::engine_ids::MSSQL);
        snapshot.pressure = None;
        let names = [
            "RBIO_RG_STORAGE",
            "RBIO_RG_REPLICA",
            "RBIO_RG_LOCALDESTAGE",
            "RBIO_RG_DESTAGE",
            "RBIO_RG_GEOREPLICA",
            "RBIO_RG_STORAGE_CHECKPOINT",
            "RBIO_RG_MIGRATION_TARGET",
        ];
        snapshot.waits = names
            .into_iter()
            .map(|name| culprit_core::WaitStat {
                category: culprit_model::waits::WaitClass::LogGovernance.category().into(),
                wait_type: Some(name.into()),
                wait_ms: Some(100.0),
                tasks: Some(1.0),
                mechanism: culprit_core::native_spec(
                    culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::MSSQL).unwrap(),
                )
                .native_wait_mechanism(name),
            })
            .collect();
        snapshot.waits.push(culprit_core::WaitStat {
            category: culprit_model::waits::WaitClass::Log.category().into(),
            wait_type: Some("WRITELOG".into()),
            wait_ms: Some(10.0),
            tasks: Some(1.0),
            mechanism: None,
        });
        let report = {
            let snapshot: &culprit_core::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
        }
        .unwrap();
        assert_eq!(report.scope, WaitScope::SinceStartup);
        let governance = report.categories.iter().find(|row| row.key == "log-governance").unwrap();
        assert_eq!(governance.mechanisms.len(), 7);
        assert_eq!(governance.wait_ms, 700.0);
        assert!(governance.queries.is_empty());
        assert!(governance.meaning.contains("Historical totals"));
        assert!(!governance.meaning.contains("disk"));
        for row in &governance.mechanisms {
            assert_eq!(row.wait_ms, 100.0);
            assert_eq!(row.native_types.len(), 1);
            assert!(governance.detail.as_ref().unwrap().contains(&row.native_types[0]));
        }
        let log = report.categories.iter().find(|row| row.key == "log").unwrap();
        assert!(log.mechanisms.is_empty());
        assert_eq!(log.wait_ms, 10.0);
    }

    #[test]
    fn a_forged_mechanism_or_another_engines_same_named_wait_cannot_supply_typed_subtotals() {
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines().filter(|owner| owner.spec().wait_sampling().is_some()) {
            let mut snapshot = snapshot_with(owner.id());
            snapshot.waits = vec![culprit_core::WaitStat {
                category: culprit_model::waits::WaitClass::LogGovernance.category().into(),
                wait_type: Some("WRITELOG".into()),
                wait_ms: Some(100.0),
                tasks: None,
                mechanism: culprit_core::native_spec(
                    culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::MSSQL).unwrap(),
                )
                .native_wait_mechanism("RBIO_RG_STORAGE"),
            }];
            let report =
                crate::views::waits::explain_in(&snapshot, culprit_core::EngineAccess::admitted(owner)).unwrap();
            assert!(report.categories.iter().all(|row| row.mechanisms.is_empty()));
        }
    }
}

#[cfg(test)]
mod period_pins;
#[cfg(test)]
mod query_store_note_pins;

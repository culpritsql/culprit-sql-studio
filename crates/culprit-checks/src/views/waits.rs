//! Waits, explained: each category of waiting in plain words, what the numbers say about this database, and the
//! queries behind it.

use std::collections::BTreeMap;

use culprit_check_kit::{Scan, statement_handle::app_queries_with_profile};
use culprit_model::{
    Engine, Profile, ServerInfo, WaitPolicyPeriod, WaitScope, format,
    resources::Pressure,
    t,
    wait_categories::category_info_in,
    waits::{
        ActivityReport, WaitCategory, WaitClass, WaitMechanism, WaitMechanismSummary, WaitQuery, WaitStat, WaitsReport,
    },
    workload::{QueryStat, Workload},
};

use crate::waits::{WaitTotals, wait_totals};

pub type QueryHandle<'a, Query> = dyn Fn(&Query) -> String + 'a;
type WaitContributor<'a, Query> = (&'a Query, f64);
type WaitContributors<'a, Query> = [WaitContributor<'a, Query>];
type AttributedWaits<'a, Query> = BTreeMap<WaitClass, Vec<WaitContributor<'a, Query>>>;

/// Queries listed per category.
const MAX_QUERIES: usize = 12;
/// Internal list selection only; native aggregate and query-attributed populations need not be comparable.
const MIN_QUERY_WEIGHT: f64 = 0.005;
/// "Big result sets" for the network explanation.
const BIG_RESULT_ROWS: f64 = 10_000.0;

/// Uniform read view over either Core's wire `WaitStat` or `culprit_model::waits::WaitStat`.
pub trait WaitReading {
    fn measured_wait_ms(&self) -> Option<f64>;
    fn wait_class(&self) -> WaitClass;
    fn wait_type(&self) -> Option<&str>;
    fn wait_mechanism(&self) -> Option<WaitMechanism>;
}

impl WaitReading for WaitStat {
    fn measured_wait_ms(&self) -> Option<f64> {
        self.wait_ms.filter(|ms| ms.is_finite() && *ms >= 0.0)
    }

    fn wait_class(&self) -> WaitClass {
        self.category.unwrap_or(WaitClass::Other)
    }

    fn wait_type(&self) -> Option<&str> {
        self.wait_type.as_deref()
    }

    fn wait_mechanism(&self) -> Option<WaitMechanism> {
        self.mechanism
    }
}

/// Borrowed portable inputs needed to explain a scan's waits without binding to Core's snapshot wrapper.
pub struct WaitsInput<'a, P, C, V, W, T, SW> {
    pub engine: Engine,
    pub profile: &'a Profile,
    pub server: &'a ServerInfo,
    pub waits: &'a [SW],
    /// Original observations determine membership, attribution and ordering.
    pub workload: Option<&'a Workload<P, C, V, W, T>>,
    /// Only this view may supply statement text and handles for publication.
    pub display_workload: Option<&'a Workload<P, C, V, W, T>>,
    pub uptime_hours: Option<f64>,
    pub is_monitoring: &'a dyn Fn(&str) -> bool,
    pub native_wait_mechanism: &'a dyn Fn(&str) -> Option<WaitMechanism>,
    pub query_handle: &'a QueryHandle<'a, QueryStat<P, C, V, W, T>>,
    pub pending_memory_grants: Option<f64>,
    pub activity: Option<ActivityReport>,
    pub engine_notes: &'a dyn Fn(WaitScope) -> Vec<String>,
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

pub fn basis_from_scan(scan: &Scan<'_>, is_monitoring: impl Fn(&str) -> bool) -> Option<WaitBasis> {
    let input = WaitInput::from_scan(scan);
    let (scope, source) = input.scope_and_source(is_monitoring)?;
    Some(WaitBasis { scope, source, total_ms: input.total_ms() })
}

pub struct WaitInput<'s> {
    engine: Engine,
    server: &'s ServerInfo,
    waits: &'s [WaitStat],
    workload: Option<&'s Workload>,
    pressure: Option<&'s Pressure>,
}

impl<'s> WaitInput<'s> {
    pub fn from_scan(scan: &Scan<'s>) -> Self {
        let fields = scan.base().fields();
        Self {
            engine: scan.engine(),
            server: scan.server(),
            waits: &fields.waits,
            workload: fields.workload.as_ref(),
            pressure: fields.pressure.as_ref(),
        }
    }

    pub fn total_ms(&self) -> Option<f64> {
        wait_totals(self.waits.iter().map(|wait| (wait.measured_wait_ms(), wait.wait_class(), wait.wait_type()))).total
    }

    pub fn scope_and_source(&self, is_monitoring: impl Fn(&str) -> bool) -> Option<(WaitScope, String)> {
        let profile = self.engine.spec();
        let attributed = self.workload.is_some_and(|workload| {
            app_queries_with_profile(&workload.queries, profile, is_monitoring)
                .any(|q| q.waits.iter().any(|wait| wait.measured_wait_ms().is_some_and(|ms| ms > 0.0)))
        });
        let server = profile.server_policy(self.server).ok()?;
        let period = WaitPolicyPeriod {
            server,
            workload_hours: self.workload.and_then(Workload::measurement_hours),
            uptime_hours: self.pressure.and_then(|pressure| pressure.uptime_hours),
        };
        profile.wait_report_scope_and_source(period, attributed)
    }
}

pub fn explain<P, C, V, W: WaitReading, T, SW: WaitReading>(
    input: WaitsInput<'_, P, C, V, W, T, SW>,
) -> Option<WaitsReport> {
    let profile = input.profile;
    let server = profile.server_policy(input.server).ok()?;
    let WaitTotals { categories: totals, measured, total } =
        wait_totals(input.waits.iter().map(|wait| (wait.measured_wait_ms(), wait.wait_class(), wait.wait_type())));
    let period = WaitPolicyPeriod {
        server,
        workload_hours: input.workload.and_then(Workload::measurement_hours),
        uptime_hours: input.uptime_hours,
    };
    let queries_slice: &[QueryStat<P, C, V, W, T>] = input.workload.map_or(&[], |w| w.queries.as_slice());
    let application_queries = || app_queries_with_profile(queries_slice, profile, |text| (input.is_monitoring)(text));
    let has_attribution =
        application_queries().any(|q| q.waits.iter().any(|wait| wait.measured_wait_ms().is_some_and(|ms| ms > 0.0)));
    let (scope, source) = profile.wait_report_scope_and_source(period, has_attribution)?;
    // Plans Culprit (or a person) asked for are not part of the application's workload.
    let queries: Vec<&QueryStat<P, C, V, W, T>> =
        application_queries().filter(|q| !q.text.trim_start().to_ascii_uppercase().starts_with("EXPLAIN")).collect();
    let attributed = attribute(&queries);
    let activity = input.activity;
    if measured <= 0.0 && attributed.is_empty() {
        let activity = activity?;
        return Some(WaitsReport {
            engine: input.engine.id(),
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
        .map(|(&key, (ms, types))| {
            let (label, meaning) = category_info_in(key, profile);
            let top_wait = types.iter().max_by(|a, b| a.1.total_cmp(b.1)).map(|(t, _)| t.clone());
            let contributors = attributed.get(&key).map(Vec::as_slice).unwrap_or(&[]);
            let mechanisms = mechanisms(input.waits, key, input.native_wait_mechanism);
            let mut category = WaitCategory {
                mechanisms,
                key,
                label,
                wait_ms: *ms,
                share: if measured > 0.0 { ms / measured } else { 0.0 },
                top_wait,
                meaning,
                detail: None,
                queries: Vec::new(),
                attribution: None,
            };
            fill_queries(&mut category, contributors, input.display_workload);
            category.detail = if category.mechanisms.is_empty() {
                detail(input.display_workload, input.pending_memory_grants, input.query_handle, &category, contributors)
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
                category.attribution = Some(profile.wait_not_per_statement(server, key.key()));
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
    notes.extend((input.engine_notes)(scope));
    Some(WaitsReport { engine: input.engine.id(), scope, source, total_ms: total, categories, notes, activity })
}

fn mechanisms<SW: WaitReading>(
    waits: &[SW],
    category: WaitClass,
    native_wait_mechanism: &dyn Fn(&str) -> Option<WaitMechanism>,
) -> Vec<WaitMechanismSummary> {
    let mut summaries = BTreeMap::<WaitMechanism, WaitMechanismSummary>::new();
    for wait in waits.iter().filter(|wait| wait.wait_class() == category) {
        let Some(mechanism) = wait.wait_mechanism() else { continue };
        let Some(native_type) = wait.wait_type() else { continue };
        let Some(ms) = wait.measured_wait_ms().filter(|ms| *ms > 0.0) else { continue };
        if mechanism.class() != category || native_wait_mechanism(native_type) != Some(mechanism) {
            continue;
        }
        let row = summaries.entry(mechanism).or_insert_with(|| WaitMechanismSummary {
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

/// Each query's wait time per shared wait class.
fn attribute<'a, P, C, V, W: WaitReading, T>(
    queries: &[&'a QueryStat<P, C, V, W, T>],
) -> AttributedWaits<'a, QueryStat<P, C, V, W, T>> {
    let mut out = AttributedWaits::new();
    for q in queries {
        let mut per_key: BTreeMap<WaitClass, f64> = BTreeMap::new();
        for w in &q.waits {
            if let Some(ms) = w.measured_wait_ms() {
                *per_key.entry(w.wait_class()).or_default() += ms;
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

fn fill_queries<P, C, V, W, T>(
    category: &mut WaitCategory,
    contributors: &WaitContributors<'_, QueryStat<P, C, V, W, T>>,
    display: Option<&Workload<P, C, V, W, T>>,
) {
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
            text: display.and_then(|rows| rows.query(&q.id)).map(|row| one_line(&row.text, 160)).unwrap_or_default(),
            wait_ms: *ms,
            mean_recorded_ms: mean_recorded_ms(*ms, q.executions),
            executions: q.executions,
            rows_per_run: q.rows.filter(|_| q.executions > 0.0).map(|r| r / q.executions),
        })
        .collect();
}

pub fn mean_recorded_ms(recorded_ms: f64, executions: f64) -> Option<f64> {
    if !executions.is_finite() || executions <= 0.0 {
        return None;
    }
    let mean = recorded_ms / executions;
    (mean.is_finite() && mean >= 0.0).then_some(mean)
}

/// One sentence about what this database's numbers say for the category.
fn detail<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    pending_memory_grants: Option<f64>,
    query_handle: &QueryHandle<'_, QueryStat<P, C, V, W, T>>,
    category: &WaitCategory,
    contributors: &WaitContributors<'_, QueryStat<P, C, V, W, T>>,
) -> Option<String> {
    let top = category.queries.first();
    // Native query and category totals retain their independent populations; only exact observed time is stated.
    let query = |q: &WaitQuery| capitalize(&handle(workload, &q.id, query_handle));
    let time = |q: &WaitQuery| format::duration(q.wait_ms);
    match category.key {
        WaitClass::Network => {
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
        WaitClass::Lock => top.map(|q| t!("view.waits.detail.lock", query = query(q), time = time(q))),
        WaitClass::Memory => {
            top.map(|q| t!("view.waits.detail.recorded_time", query = query(q), time = time(q))).or_else(|| {
                pending_memory_grants
                    .filter(|&pending| pending > 0.0)
                    .map(|pending| t!("view.waits.detail.grants_pending", n = pending, count = format::count(pending)))
            })
        }
        WaitClass::Io => top.map(|q| {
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
        WaitClass::Parallelism => top.map(|q| t!("view.waits.detail.parallelism", query = query(q), time = time(q))),
        WaitClass::Compilation => match top {
            Some(q) => Some(t!("view.waits.detail.recorded_time", query = query(q), time = time(q))),
            None => Some(t!("view.waits.detail.compiling")),
        },
        WaitClass::Cpu
        | WaitClass::Workers
        | WaitClass::Rpc
        | WaitClass::Storage
        | WaitClass::Rows
        | WaitClass::Latch
        | WaitClass::Log
        | WaitClass::LogGovernance
        | WaitClass::Other => top.map(|q| t!("view.waits.detail.recorded_time", query = query(q), time = time(q))),
    }
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
}

fn handle<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    id: &str,
    query_handle: &QueryHandle<'_, QueryStat<P, C, V, W, T>>,
) -> String {
    workload.and_then(|w| w.query(id)).map(query_handle).unwrap_or_else(|| t!("view.waits.query", id = id))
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
mod tests {
    use super::*;

    #[test]
    fn mean_recorded_ms_rejects_zero_negative_and_non_finite_values() {
        assert_eq!(mean_recorded_ms(100.0, 0.0), None);
        assert_eq!(mean_recorded_ms(100.0, -5.0), None);
        assert_eq!(mean_recorded_ms(f64::NAN, 10.0), None);
        assert_eq!(mean_recorded_ms(f64::INFINITY, 10.0), None);
        assert_eq!(mean_recorded_ms(250.0, 10.0), Some(25.0));
    }

    #[test]
    fn one_line_collapses_whitespace_and_truncates_with_ellipsis() {
        assert_eq!(one_line("SELECT\n  a,\n  b\nFROM t", 40), "SELECT a, b FROM t");
        assert_eq!(one_line("SELECT long_column_name FROM orders", 12), "SELECT long…");
    }
}

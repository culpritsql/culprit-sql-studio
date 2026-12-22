//! Waits, explained: each category of waiting in plain words, what the numbers say about this database, and the
//! queries behind it.

use std::collections::BTreeMap;

use culprit_check_kit::{
    Scan,
    engine_policy::PlanAnalysisPolicy,
    statement_handle::{capitalize, indexed_app_queries},
};
use culprit_model::{
    Engine, Profile, ServerInfo, WaitPolicyPeriod, WaitScope, format,
    resources::Pressure,
    sql::{leading_keyword, statement_body},
    t,
    wait_categories::category_info_in,
    waits::{
        ActivityCategory, ActivityHistory, ActivityQuery, ActivityReport, WaitCategory, WaitClass, WaitMechanism,
        WaitMechanismSummary, WaitQuery, WaitStat, WaitsReport,
    },
    workload::{QueryStat, Workload},
};

use crate::waits::{WaitTotals, wait_totals};

/// Display and measurements stay paired through filtering, ranking and truncation.
struct WaitContributor<'a, Query> {
    observed: &'a Query,
    display: Option<&'a Query>,
    wait_ms: f64,
}

type AttributedWaits<'a, Query> = BTreeMap<WaitClass, Vec<WaitContributor<'a, Query>>>;

/// Queries listed per category.
const MAX_QUERIES: usize = 12;
/// Internal list selection only; native aggregate and query-attributed populations need not be comparable.
const MIN_QUERY_WEIGHT: f64 = 0.005;
/// "Big result sets" for the network explanation.
const BIG_RESULT_ROWS: f64 = 10_000.0;

/// Borrowed wait readings used for both observed and disclosure-filtered rows.
pub trait WaitReading {
    fn measured_wait_ms(&self) -> Option<f64>;
    fn wait_class(&self) -> WaitClass;
    fn wait_type(&self) -> Option<&str>;
    fn wait_mechanism(&self) -> Option<WaitMechanism>;
}

impl<C> WaitReading for WaitStat<C>
where
    WaitStat<C>: culprit_model::waits::RecordedWait,
{
    fn measured_wait_ms(&self) -> Option<f64> {
        WaitStat::measured_wait_ms(self)
    }
    fn wait_class(&self) -> WaitClass {
        culprit_model::waits::RecordedWait::class(self).unwrap_or(WaitClass::Other)
    }
    fn wait_type(&self) -> Option<&str> {
        self.wait_type.as_deref()
    }

    fn wait_mechanism(&self) -> Option<WaitMechanism> {
        self.mechanism
    }
}

/// Borrowed portable inputs needed to explain a scan's waits without binding to Core's snapshot wrapper.
pub struct WaitsInput<'a, P, C, V, W, SW> {
    pub engine: Engine,
    pub server: &'a ServerInfo,
    pub waits: &'a [SW],
    /// Original observations determine membership, attribution and ordering.
    pub workload: Option<&'a Workload<P, C, V, W>>,
    /// Only this view may supply statement text and handles for publication.
    pub display_workload: Option<&'a Workload<P, C, V, W>>,
    pub pressure: Option<&'a Pressure>,
    pub native_wait_mechanism: &'a dyn Fn(&str) -> Option<WaitMechanism>,
    pub plan_rules: &'a PlanAnalysisPolicy,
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

pub fn basis_from_scan(scan: &Scan<'_>) -> Option<WaitBasis> {
    let input = WaitInput::from_scan(scan);
    let (scope, source) = input.scope_and_source()?;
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

    pub fn scope_and_source(&self) -> Option<(WaitScope, String)> {
        let profile = self.engine.spec();
        let attributed = wait_statements(self.workload, profile)
            .any(|(_, q)| q.waits.iter().any(|wait| wait.measured_wait_ms().is_some_and(|ms| ms > 0.0)));
        let server = profile.server_policy(self.server).ok()?;
        let period = WaitPolicyPeriod {
            server,
            workload_hours: self.workload.and_then(Workload::measurement_hours),
            uptime_hours: self.pressure.and_then(|pressure| pressure.uptime_hours),
        };
        profile.wait_report_scope_and_source(period, attributed)
    }
}

pub fn explain<P, C, V, W: WaitReading, SW: WaitReading>(input: WaitsInput<'_, P, C, V, W, SW>) -> Option<WaitsReport> {
    let profile = input.engine.spec();
    let pending_memory_grants = input.pressure.and_then(|pressure| {
        let rule = profile.signal_rule(culprit_model::resources::signal_id::MEMORY_GRANTS_PENDING)?;
        pressure.signal(&culprit_model::MetricKey::from_static(rule.key))?.current_database_queue()
    });
    let server = profile.server_policy(input.server).ok()?;
    let WaitTotals { categories: totals, measured, total } =
        wait_totals(input.waits.iter().map(|wait| (wait.measured_wait_ms(), wait.wait_class(), wait.wait_type())));
    let period = WaitPolicyPeriod {
        server,
        workload_hours: input.workload.and_then(Workload::measurement_hours),
        uptime_hours: input.pressure.and_then(|pressure| pressure.uptime_hours),
    };
    let attributed = attribute(input.workload, input.display_workload, profile);
    let (scope, source) = profile.wait_report_scope_and_source(period, !attributed.is_empty())?;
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
            fill_queries(&mut category, contributors);
            category.detail = if category.mechanisms.is_empty() {
                detail(pending_memory_grants, input.plan_rules, &category, contributors.first())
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
    if attributed.values().flatten().any(|row| {
        !row.observed.waits_coverage.as_ref().is_some_and(|coverage| coverage.complete && coverage.is_valid())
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
/// Monitoring statements and plan requests have no application wait attribution.
fn wait_statements<'a, P, C, V, W>(
    workload: Option<&'a Workload<P, C, V, W>>,
    profile: &'a Profile,
) -> impl Iterator<Item = (usize, &'a QueryStat<P, C, V, W>)> + 'a {
    let queries = workload.map_or(&[][..], |w| w.queries.as_slice());
    indexed_app_queries(queries, profile)
        .filter(|(_, query)| leading_keyword(statement_body(&query.text)).as_deref() != Some("explain"))
}

fn attribute<'a, P, C, V, W: WaitReading>(
    workload: Option<&'a Workload<P, C, V, W>>,
    display: Option<&'a Workload<P, C, V, W>>,
    profile: &'a Profile,
) -> AttributedWaits<'a, QueryStat<P, C, V, W>> {
    let mut out = AttributedWaits::new();
    for (position, q) in wait_statements(workload, profile) {
        let display = display
            .and_then(|rows| rows.queries.get(position))
            .filter(|row| crate::workload_evidence::same_display_key(q, row));
        let mut per_key: BTreeMap<WaitClass, f64> = BTreeMap::new();
        for w in &q.waits {
            if let Some(ms) = w.measured_wait_ms() {
                *per_key.entry(w.wait_class()).or_default() += ms;
            }
        }
        for (key, ms) in per_key {
            if ms > 0.0 {
                out.entry(key).or_default().push(WaitContributor { observed: q, display, wait_ms: ms });
            }
        }
    }
    for list in out.values_mut() {
        list.sort_by(|a, b| b.wait_ms.total_cmp(&a.wait_ms));
    }
    out
}

fn fill_queries<P, C, V, W>(category: &mut WaitCategory, contributors: &[WaitContributor<'_, QueryStat<P, C, V, W>>]) {
    let attributed: f64 = contributors.iter().map(|row| row.wait_ms).sum();
    // This ratio only selects a bounded list. It establishes no relationship to an independently captured category.
    category.queries = contributors
        .iter()
        .enumerate()
        .filter(|(i, row)| *i == 0 || attributed <= 0.0 || row.wait_ms / attributed >= MIN_QUERY_WEIGHT)
        .map(|(_, c)| c)
        .take(MAX_QUERIES)
        .map(|WaitContributor { observed: q, display, wait_ms: ms }| WaitQuery {
            id: q.id.clone(),
            text: display.map(|row| one_line(&row.text, 160)).unwrap_or_default(),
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
fn detail<P, C, V, W>(
    pending_memory_grants: Option<f64>,
    plan_rules: &PlanAnalysisPolicy,
    category: &WaitCategory,
    contributor: Option<&WaitContributor<'_, QueryStat<P, C, V, W>>>,
) -> Option<String> {
    let top = category.queries.first();
    // Only the paired display statement can supply a label. A missing projection never reveals original text.
    let query = |q: &WaitQuery| {
        let handle = contributor
            .and_then(|row| row.display)
            .map(|display| plan_rules.query_handle_of(display).words())
            .unwrap_or_else(|| t!("view.waits.query", id = &q.id));
        capitalize(&handle)
    };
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
                        count = format::digits(n.to_string()),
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
            let reads = contributor
                .map(|record| record.observed)
                .filter(|s| s.executions > 0.0)
                .and_then(|s| s.physical_reads.map(|p| p / s.executions));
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

fn one_line(text: &str, max: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        return flat;
    }
    let cut: String = flat.chars().take(max - 1).collect();
    format!("{}…", cut.trim_end())
}

const MAX_ACTIVITY_QUERIES: usize = 12;

/// Weighted activity samples are a separate measurement from query elapsed time.
pub fn activity<'a>(
    history: &ActivityHistory,
    queries: impl Iterator<Item = (&'a str, &'a str)>,
    label: impl Fn(WaitClass) -> String,
) -> ActivityReport {
    let mut period = history.period.clone();
    let mut categories = BTreeMap::<WaitClass, ActivityCategory>::new();
    let mut total = 0.0;
    let mut observations = 0.0;
    let names: BTreeMap<_, String> = queries
        .map(|(id, text)| {
            (
                id,
                text.split_whitespace()
                    .flat_map(|w| w.chars().chain(std::iter::once(' ')))
                    .take(200)
                    .collect::<String>()
                    .trim_end()
                    .into(),
            )
        })
        .collect();
    for event in history.events.iter().take(10_000) {
        if !event.weighted_observations.is_finite()
            || event.weighted_observations <= 0.0
            || !event.observations.is_finite()
            || event.observations <= 0.0
            || !(total + event.weighted_observations).is_finite()
            || !(observations + event.observations).is_finite()
        {
            period.partial = true;
            continue;
        }
        let key = WaitClass::classify(&event.category);
        let category = categories.entry(key).or_insert_with(|| ActivityCategory {
            key,
            label: label(key),
            observations: 0.0,
            weighted_observations: 0.0,
            share: 0.0,
            events: vec![],
            queries: vec![],
        });
        category.observations += event.observations;
        category.weighted_observations += event.weighted_observations;
        category.events.push(event.clone());
        observations += event.observations;
        total += event.weighted_observations;
    }
    period.partial |= history.events.len() > 10_000;
    period.observations = observations;
    period.weighted_observations = total;
    let mut categories: Vec<_> = categories.into_values().collect();
    for category in &mut categories {
        category.share = category.weighted_observations / total;
        category.events.sort_by(|a, b| b.weighted_observations.total_cmp(&a.weighted_observations));
        let mut queries = BTreeMap::<String, ActivityQuery>::new();
        for event in &category.events {
            let Some(id) = &event.query_id else { continue };
            let query = queries.entry(id.clone()).or_insert_with(|| ActivityQuery {
                id: id.clone(),
                text: names.get(id.as_str()).cloned(),
                observations: 0.0,
                weighted_observations: 0.0,
                share_of_category: 0.0,
            });
            query.observations += event.observations;
            query.weighted_observations += event.weighted_observations;
        }
        category.queries = queries.into_values().collect();
        category.queries.sort_by(|a, b| b.weighted_observations.total_cmp(&a.weighted_observations));
        category.queries.truncate(MAX_ACTIVITY_QUERIES);
        for query in &mut category.queries {
            query.share_of_category = query.weighted_observations / category.weighted_observations;
        }
    }
    categories.sort_by(|a, b| b.weighted_observations.total_cmp(&a.weighted_observations));
    ActivityReport { period, categories }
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

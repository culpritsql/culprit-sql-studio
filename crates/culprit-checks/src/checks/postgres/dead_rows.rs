//! The `dead-rows` check: Tables carrying many dead tuples, which bloat storage and slow scans.

use std::sync::LazyLock;

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Scan, ScoreBasis, Verdict, Wording, Words, evidence::Requirement,
};
use culprit_model::finding::{Actionability, CatalogObjectRef, FindingCause};

use crate::checks::config::kit;
use crate::checks::maintenance::*;
use crate::evidence::Requirement as Evidence;
use culprit_core::{EngineAccess, OpenTransaction, TableStat};
use culprit_model::t;

pub fn dead_rows_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.dead_rows.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_core::engine_ids::POSTGRES],
        requires: vec![Capability::TableStats],
        description: t!("check.dead_rows.info.description"),
    }
}

check!(
    DeadRowsCheck: dead_rows_info,
    decide = dead_rows_cases, policy = admitted,
    render = dead_rows_finding,
    case<'s> = (EngineAccess, DeadRows<'s>),
    evidence = &[Evidence::Tables(crate::evidence::TableMeasure::DeadRows), Evidence::Settings],
);

/// The dead-rows findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn dead_rows(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &culprit_core::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::Check::run_in(
            &DeadRowsCheck,
            snapshot,
            culprit_core::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// When autovacuum vacuums `t`: its own storage parameters, else the server's settings, else PostgreSQL's defaults
/// (50 rows + 20% of the table). `None` when autovacuum is off for it (or for the server).
pub(super) fn vacuum_trigger(snapshot: &Snapshot, t: &culprit_core::TableStat, live: f64) -> Option<f64> {
    autovacuum_trigger(snapshot, t, live, "vacuum")
}

/// What the dead rows of a table establish.
#[derive(Clone)]
pub enum DeadRows<'s> {
    /// Dead rows past twice the table's autovacuum trigger, or piling up with autovacuum off for it.
    Backlog(Backlog<'s>),
    /// A multi-million-row table whose scale factor makes autovacuum wait for a large pile of dead rows.
    ScaleFactor(ScaleFactor<'s>),
    /// Autovacuum switched off in the table's storage parameters.
    Disabled(Disabled<'s>),
}

/// A table with more dead rows than autovacuum lets pile up, and why they are there.
#[derive(Clone)]
pub struct Backlog<'s> {
    table: &'s TableStat,
    live: f64,
    dead: f64,
    /// Dead rows' share of all its rows.
    ratio: f64,
    /// The dead rows at which autovacuum visits it; `None` with autovacuum off for it.
    trigger: Option<f64>,
    cause: Cause,
    last_vacuum: LastVacuum<'s>,
    /// The storage options the fix sets, when it vacuums: a smaller scale factor, autovacuum back on, or both.
    options: Option<&'static str>,
    severity: Severity,
}

/// What the scan establishes about why the dead rows are there, which also decides the fix and how to verify it.
#[derive(Clone)]
enum Cause {
    /// A cleanup holder was observed: it can keep some of them, how many isn't known.
    Held(Vec<OpenTransaction>),
    /// Vacuum ran within the last hour: they may have died since, or an older snapshot may keep them.
    RecentVacuum,
    /// Autovacuum should have visited at this many dead rows, and is behind.
    Behind(f64),
    /// Autovacuum is off for the table.
    Off,
}

/// When the table was last vacuumed.
#[derive(Clone)]
enum LastVacuum<'s> {
    /// This many days before the scan.
    DaysAgo(f64),
    /// On this date, which doesn't read as before the scan.
    On(&'s str),
    Never,
}

/// A large, busy table whose scale factor makes autovacuum wait for many dead rows before it starts.
#[derive(Clone)]
pub struct ScaleFactor<'s> {
    table: &'s TableStat,
    live: f64,
    dead: f64,
    trigger: f64,
    factor: f64,
}

/// A table whose storage parameters switch autovacuum off.
#[derive(Clone)]
pub struct Disabled<'s> {
    table: &'s TableStat,
    /// The option as the table's reloptions say it.
    option: &'s str,
    /// It is the table's TOAST table that autovacuum skips.
    toast: bool,
    live: f64,
    dead: f64,
    severity: Severity,
}

fn dead_rows_cases(snapshot: &Snapshot, access: EngineAccess) -> Vec<(EngineAccess, DeadRows<'_>)> {
    if access.id() != culprit_core::engine_ids::POSTGRES {
        return Vec::new();
    }
    decide(snapshot).into_iter().map(|case| (access, case)).collect()
}

fn decide(snapshot: &Snapshot) -> Vec<DeadRows<'_>> {
    let backlogs: Vec<Backlog<'_>> = snapshot.tables.iter().filter_map(|t| backlog(snapshot, t)).collect();
    let behind: Vec<String> = backlogs.iter().map(|b| b.table.qualified()).collect();
    let mut out: Vec<DeadRows<'_>> = backlogs.into_iter().map(DeadRows::Backlog).collect();
    out.extend(large_table_autovacuum_scale(snapshot, &behind).into_iter().map(DeadRows::ScaleFactor));
    out.extend(disabled_autovacuum(snapshot, &behind).into_iter().map(DeadRows::Disabled));
    out
}

fn backlog<'s>(snapshot: &'s Snapshot, t: &'s TableStat) -> Option<Backlog<'s>> {
    let live = t.rows?;
    let dead = t.dead_rows?;
    // A busy table reaches its trigger (by default 20% of it dead) between every two autovacuum runs: that is
    // autovacuum's rhythm. Past twice the trigger it is behind; with autovacuum off for the table, any real pile of
    // dead rows stays.
    let trigger = vacuum_trigger(snapshot, t, live);
    let limit = trigger.map_or(live * 0.2, |tr| tr * DEAD_MARGIN);
    if dead < 10_000.0 || dead < limit {
        return None;
    }
    let ratio = dead / (live + dead).max(1.0);
    let last = t.last_vacuum.as_deref().and_then(|d| days_between(d, snapshot.taken_at.as_str())).filter(|d| *d >= 0.0);
    // A recent vacuum and a dead-row estimate do not prove a blocked horizon: writes may have followed it.
    let recent_vacuum = last.is_some_and(|d| d * 24.0 < 1.0);
    let holders = data_cleanup_holders(snapshot);
    let holder = (!holders.is_empty()).then_some(holders);
    let cause = match (trigger, holder) {
        (Some(_), Some(h)) => Cause::Held(h),
        (Some(_), None) if recent_vacuum => Cause::RecentVacuum,
        (Some(tr), None) => Cause::Behind(tr),
        (None, _) => Cause::Off,
    };
    // Sooner, never later: a table already set below 0.02 keeps its own factor.
    let factor = autovacuum_setting(snapshot, t, "autovacuum_vacuum_scale_factor").unwrap_or(0.2);
    let options = match (factor > 0.02, trigger.is_none()) {
        (true, true) => Some("autovacuum_vacuum_scale_factor = 0.02, autovacuum_enabled = true"),
        (true, false) => Some("autovacuum_vacuum_scale_factor = 0.02"),
        (false, true) => Some("autovacuum_enabled = true"),
        (false, false) => None,
    };
    Some(Backlog {
        table: t,
        live,
        dead,
        ratio,
        trigger,
        cause,
        last_vacuum: match (t.last_vacuum.as_deref(), last) {
            (Some(_), Some(days)) => LastVacuum::DaysAgo(days),
            (Some(d), None) => LastVacuum::On(d),
            (None, _) => LastVacuum::Never,
        },
        options,
        severity: if t.storage.as_ref().is_some_and(|s| s.autovacuum_off()) {
            Severity::High
        } else if ratio >= 0.5 && dead >= 1_000_000.0 {
            Severity::Medium
        } else {
            Severity::Low
        },
    })
}

/// Multi-million-row tables (`>= 5M` live rows) with active row churn (`>= 100k` dead rows or `>= 250k` updates/deletes)
/// that still use a large `autovacuum_vacuum_scale_factor` (`>= 0.1`), so autovacuum waits for a million or more dead
/// rows before starting. Tables already `behind` have a finding of their own.
fn large_table_autovacuum_scale<'s>(snapshot: &'s Snapshot, behind: &[String]) -> Vec<ScaleFactor<'s>> {
    let server_scale =
        snapshot.setting("autovacuum_vacuum_scale_factor").and_then(|s| s.value.trim().parse::<f64>().ok());
    snapshot
        .tables
        .iter()
        .filter_map(|t| {
            if t.partition_of.is_some() {
                return None;
            }
            let live = t.rows.filter(|r| *r >= 5_000_000.0)?;
            let dead = t.dead_rows.unwrap_or(0.0);
            let churn = t.updates.unwrap_or(0.0) + t.deletes.unwrap_or(0.0);
            if dead < 100_000.0 && churn < 250_000.0 {
                return None;
            }
            let table_name = t.qualified();
            if behind.contains(&table_name) {
                return None;
            }
            // Tables >= 10M rows without a per-table scale factor on a server with autovacuum_vacuum_scale_factor >= 0.2
            // and >= 1% churn are already covered by `config:autovacuum-scale`.
            let inherits_server_scale = t
                .storage
                .as_ref()
                .is_none_or(|s| s.option("autovacuum_vacuum_scale_factor").is_none() && !s.autovacuum_off());
            if live >= 10_000_000.0
                && inherits_server_scale
                && server_scale.is_some_and(|v| v >= 0.2)
                && ((t.updates.is_none() && t.deletes.is_none()) || churn >= live * 0.01)
            {
                return None;
            }
            let trigger = vacuum_trigger(snapshot, t, live)?;
            let factor = autovacuum_setting(snapshot, t, "autovacuum_vacuum_scale_factor").unwrap_or(0.2);
            if factor < 0.1 || trigger < 500_000.0 {
                return None;
            }
            Some(ScaleFactor { table: t, live, dead, trigger, factor })
        })
        .collect()
}

/// PostgreSQL tables where per-table `autovacuum_enabled` (or `toast.autovacuum_enabled`) was explicitly set to
/// `false` / `off` in `reloptions`.
fn disabled_autovacuum<'s>(snapshot: &'s Snapshot, behind: &[String]) -> Vec<Disabled<'s>> {
    snapshot
        .tables
        .iter()
        .filter_map(|t| {
            let table_name = t.qualified();
            // A table whose main heap already has a backlog finding includes `autovacuum_enabled = true` in that
            // finding's fix; a separate finding only when it hasn't one or `toast.autovacuum_enabled` is off.
            let has_main_dead_rows = behind.iter().any(|b| b.eq_ignore_ascii_case(&table_name));
            let options = &t.storage.as_ref()?.options;
            let option = options.iter().find(|o| {
                let Some((k, v)) = o.split_once('=') else { return false };
                let k = k.trim();
                let v = v.trim();
                let is_main = k.eq_ignore_ascii_case("autovacuum_enabled");
                let is_toast = k.eq_ignore_ascii_case("toast.autovacuum_enabled");
                ((is_main && !has_main_dead_rows) || is_toast)
                    && matches!(v.to_ascii_lowercase().as_str(), "false" | "off" | "no" | "0")
            })?;
            let live = t.rows.unwrap_or(0.0);
            let dead = t.dead_rows.unwrap_or(0.0);
            Some(Disabled {
                table: t,
                option,
                toast: option.trim().to_ascii_lowercase().starts_with("toast."),
                live,
                dead,
                severity: if dead >= 10_000.0 || live >= 100_000.0 || t.xid_age.unwrap_or(0.0) >= 50_000_000.0 {
                    Severity::High
                } else {
                    Severity::Medium
                },
            })
        })
        .collect()
}

fn dead_rows_finding(_: &Snapshot, (access, case): (EngineAccess, DeadRows<'_>)) -> Finding {
    let words = words(&case, |schema, table| qualified_in(access.profile().dialect(), schema, table));
    let verdict = verdict(&case);
    kit::legacy("dead-rows", evidence(case), verdict, words)
}

fn verdict(case: &DeadRows<'_>) -> Verdict {
    let (severity, actionability) = match case {
        DeadRows::Backlog(row) => (row.severity, Actionability::default()),
        DeadRows::ScaleFactor(_) => (Severity::Low, Actionability::OptionalImprovement),
        DeadRows::Disabled(row) => (row.severity, Actionability::NeedsAttention),
    };
    Verdict { category: Category::Maintenance, severity, confidence: Confidence::High, actionability }
}

fn evidence(case: DeadRows<'_>) -> Decision<DeadRows<'_>> {
    let dead = |count| kit::numeric(culprit_core::key!("check.dead_rows.metric.dead"), count, Unit::Rows);
    let live = |count| kit::numeric(culprit_core::key!("check.dead_rows.metric.live"), count, Unit::Rows);
    let trigger = |count| kit::numeric(culprit_core::key!("check.dead_rows.metric.trigger"), count, Unit::Rows);
    let (name, key, metrics, catalog_ref, score) = match &case {
        DeadRows::Backlog(row) => {
            let name = row.table.qualified();
            let mut metrics = vec![
                dead(row.dead),
                live(row.live),
                kit::numeric(culprit_core::key!("check.dead_rows.metric.dead_share"), row.ratio, Unit::Ratio),
            ];
            metrics.extend(row.trigger.map(trigger));
            let catalog_ref =
                CatalogObjectRef::Table { schema: row.table.schema.clone(), table: row.table.name.clone() };
            (
                name.clone(),
                name,
                metrics,
                Some(catalog_ref),
                ScoreBasis::Explicit(base_score(row.severity) + row.ratio * 10.0),
            )
        }
        DeadRows::ScaleFactor(row) => {
            let name = row.table.qualified();
            let mut metrics = vec![live(row.live)];
            metrics.extend((row.dead > 0.0).then(|| dead(row.dead)));
            metrics.push(trigger(row.trigger));
            (name.clone(), format!("scale-factor:{name}"), metrics, None, ScoreBasis::Severity)
        }
        DeadRows::Disabled(row) => {
            let name = row.table.qualified();
            let metrics = [(row.live > 0.0).then(|| live(row.live)), (row.dead > 0.0).then(|| dead(row.dead))]
                .into_iter()
                .flatten()
                .collect();
            (name.clone(), format!("autovacuum-disabled:{name}"), metrics, None, ScoreBasis::Severity)
        }
    };
    let mut decision = kit::decision(case, key, subject(SubjectKind::Table, name));
    if let Some(catalog_ref) = catalog_ref {
        decision.facts.cause = Some(FindingCause::DeadRows);
        decision.facts.catalog_refs.push(catalog_ref);
    }
    decision.evidence.impact.score = score;
    decision.evidence.metrics = metrics;
    decision
}

fn words(case: &DeadRows<'_>, qualified: impl Fn(&str, &str) -> String) -> Words {
    match case {
        DeadRows::Backlog(row) => backlog_words(row, qualified),
        DeadRows::ScaleFactor(row) => scale_words(row, qualified),
        DeadRows::Disabled(row) => disabled_words(row, qualified),
    }
}

fn backlog_words(b: &Backlog<'_>, qualified: impl Fn(&str, &str) -> String) -> Words {
    let t = b.table;
    let table_name = t.qualified();
    let mut words = Words::default();
    words.title = t!("check.dead_rows.title", share = format::percent(b.ratio), table = &t.name);
    let mut summary = vec![t!(
        "check.dead_rows.summary.dead",
        table = &table_name,
        dead = format::count(b.dead),
        live = format::count(b.live)
    )];
    summary.push(match b.cause {
        Cause::Held(ref holders) => t!("check.dead_rows.summary.held", holder = cleanup_holders_phrase(holders)),
        Cause::RecentVacuum => t!("check.dead_rows.summary.recent_vacuum"),
        Cause::Behind(tr) => t!(
            "check.dead_rows.summary.behind",
            trigger = format::count(tr),
            times = format!("{:.1}", b.dead / tr.max(1.0))
        ),
        Cause::Off => t!("check.dead_rows.summary.off"),
    });
    summary.push(match b.last_vacuum {
        LastVacuum::DaysAgo(days) => {
            t!("check.dead_rows.summary.vacuumed_ago", ago = format::duration(days * 86_400_000.0))
        }
        LastVacuum::On(date) => t!("check.dead_rows.summary.vacuumed_on", date = short_date(date)),
        LastVacuum::Never => t!("check.dead_rows.summary.never_vacuumed"),
    });
    words.summary = summary.join(" ");
    words.impact_label = t!("check.dead_rows.impact", dead = format::count(b.dead));
    words.metric_labels = vec![
        t!("check.dead_rows.metric.dead"),
        t!("check.dead_rows.metric.live"),
        t!("check.dead_rows.metric.dead_share"),
    ];
    if b.trigger.is_some() {
        words.metric_labels.push(t!("check.dead_rows.metric.trigger"));
    }
    let target = qualified(&t.schema, &t.name);
    words.fix = Some(match b.cause {
        Cause::Held(_) => Fix { summary: t!("check.dead_rows.fix.held"), sql: None, cost: None },
        Cause::RecentVacuum => Fix { summary: t!("check.dead_rows.fix.recent_vacuum"), sql: None, cost: None },
        Cause::Behind(_) | Cause::Off => Fix {
            summary: t!("check.dead_rows.fix.vacuum"),
            sql: Some(match b.options {
                Some(o) => format!("VACUUM (ANALYZE) {target};\nALTER TABLE {target} SET ({o});"),
                None => format!("VACUUM (ANALYZE) {target};"),
            }),
            cost: Some(t!("check.dead_rows.fix_cost.vacuum")),
        },
    });
    words.verify = vec![match b.cause {
        Cause::Held(_) => t!("check.dead_rows.verify.held"),
        Cause::RecentVacuum => t!("check.dead_rows.verify.recent_vacuum"),
        Cause::Behind(_) | Cause::Off => t!("check.dead_rows.verify.vacuum"),
    }];
    words
}

fn scale_words(s: &ScaleFactor<'_>, qualified: impl Fn(&str, &str) -> String) -> Words {
    let t = s.table;
    let table_name = t.qualified();
    let mut words = Words::default();
    words.impact_label = t!("check.dead_rows.scale_factor.impact", trigger = format::count(s.trigger));
    words.title = t!(
        "check.dead_rows.scale_factor.title",
        table = &t.name,
        live = format::count(s.live),
        trigger = format::count(s.trigger)
    );
    words.summary = t!(
        "check.dead_rows.scale_factor.summary",
        table = &table_name,
        live = format::count(s.live),
        dead = format::count(s.dead),
        factor = format::percent(s.factor),
        trigger = format::count(s.trigger)
    );
    words.metric_labels.push(t!("check.dead_rows.metric.live"));
    if s.dead > 0.0 {
        words.metric_labels.push(t!("check.dead_rows.metric.dead"));
    }
    words.metric_labels.push(t!("check.dead_rows.metric.trigger"));
    let target = qualified(&t.schema, &t.name);
    words.fix = Some(Fix {
        summary: t!("check.dead_rows.scale_factor.fix", table = &table_name),
        sql: Some(format!(
            "ALTER TABLE {target} SET (autovacuum_vacuum_scale_factor = 0.01, autovacuum_analyze_scale_factor = 0.005);"
        )),
        cost: Some(t!("check.dead_rows.scale_factor.fix_cost")),
    });
    words.verify = vec![t!("check.dead_rows.scale_factor.verify", table = &table_name)];
    words
}

fn disabled_words(d: &Disabled<'_>, qualified: impl Fn(&str, &str) -> String) -> Words {
    let t = d.table;
    let table_name = t.qualified();
    let param = if d.toast { "toast.autovacuum_enabled" } else { "autovacuum_enabled" };
    let mut words = Words::default();
    words.impact_label = t!("check.dead_rows.disabled.impact", param = param);
    words.title = t!("check.dead_rows.disabled.title", table = &t.name, param = param);
    words.summary = if d.toast {
        t!("check.dead_rows.disabled.summary_toast", table = &table_name, option = d.option, param = param)
    } else {
        t!("check.dead_rows.disabled.summary", table = &table_name, option = d.option, param = param, name = &t.name)
    };
    if d.live > 0.0 {
        words.metric_labels.push(t!("check.dead_rows.metric.live"));
    }
    if d.dead > 0.0 {
        words.metric_labels.push(t!("check.dead_rows.metric.dead"));
    }
    let target = qualified(&t.schema, &t.name);
    words.fix = Some(Fix {
        summary: t!("check.dead_rows.disabled.fix", table = &table_name, param = param),
        sql: Some(format!("ALTER TABLE {target} RESET ({param});")),
        cost: Some(t!("check.dead_rows.disabled.fix_cost")),
    });
    words.verify = vec![t!("check.dead_rows.disabled.verify", param = param, option = d.option, table = &table_name)];
    words
}

pub struct DeadRowsDiagnosis<'a>(kit::Bound<Vec<DeadRows<'a>>>);

impl<'a> DeadRowsDiagnosis<'a> {
    pub fn from_snapshot(snapshot: &'a Snapshot, access: EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&snapshot.server.engine)?;
        access.require_owner(culprit_core::engine_ids::POSTGRES)?;
        kit::Bound::from_snapshot(snapshot, decide(snapshot)).map(Self)
    }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("dead-rows", Category::Maintenance, kit::POSTGRES);
    declaration.capabilities = &[Capability::TableStats];
    declaration.requires = &[
        Requirement::Source(culprit_core::source_id::SETTINGS),
        Requirement::Observed(|scan| scan.base().fields().tables.iter().any(|table| table.dead_rows.is_some())),
    ];
    declaration
});

impl<'a> Diagnosis for DeadRowsDiagnosis<'a> {
    type Case<'s> = DeadRows<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<DeadRows<'a>>>> {
        Ok(self.0.read(scan)?.iter().cloned().map(evidence).collect())
    }

    fn verdict(&self, case: &DeadRows<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &DeadRows<'_>) -> Words {
        words(case, |schema, table| wording.qualified_name(&[schema, table]))
    }
}

culprit_check_kit::diagnose!(DeadRowsDiagnosis<'_>);

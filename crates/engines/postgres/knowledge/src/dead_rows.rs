//! PostgreSQL autovacuum findings grounded in table measurements and qualified cleanup horizons.

use std::sync::LazyLock;

use crate::autovacuum::{self, Autovacuum};
use crate::maintenance_advice::{alter_table, vacuum};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan,
    ScoreBasis, Verdict, Wording, Words,
    evidence::requirements::{Requirement, TableMeasure},
    maintenance::cleanup_holders_phrase,
    severity_score,
};
use culprit_model::catalog::{Setting, TableStat};
use culprit_model::finding::{
    Actionability, CatalogObjectRef, Category, Confidence, FindingCause, Subject, SubjectKind,
};
use culprit_model::resources::OpenTransaction;
use culprit_model::{Capability, CheckId, Fix, MetricKey, Result, Severity, SnapshotBase, Unit, format, key, t};
use culprit_postgres_portable::advice_fragments as sql;

const DEAD_MARGIN: f64 = 2.0;
const LARGE_TABLE_ROWS: f64 = 5_000_000.0;
const BUSY_DEAD_ROWS: f64 = 100_000.0;
const BUSY_CHANGES: f64 = 250_000.0;
const HIGH_SCALE: f64 = 0.1;
const HIGH_TRIGGER: f64 = 500_000.0;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let id = CheckId::parse("dead-rows").expect("declared check ID");
    let mut declaration = CheckDecl::new(
        id,
        Category::Maintenance,
        &[Requirement::Tables(TableMeasure::DeadRows), Requirement::Settings],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.dead_rows.info.title"),
            description: culprit_model::t!("check.dead_rows.info.description"),
        },
    );
    declaration.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
    declaration.capabilities = &[Capability::TableStats];
    declaration
});

pub struct DeadRowsDiagnosis {
    holders: Contributed<Vec<OpenTransaction>>,
}

impl DeadRowsDiagnosis {
    pub fn bind(holders: Contributed<Vec<OpenTransaction>>) -> Self {
        Self { holders }
    }
}

impl Diagnosis for DeadRowsDiagnosis {
    type Case<'s> = DeadRows<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let holders = scan.contribution(&self.holders)?;
        Ok(decide(scan.base(), holders).into_iter().map(evidence).collect())
    }

    fn verdict(&self, case: &DeadRows<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &DeadRows<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(DeadRowsDiagnosis);

fn numeric(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("declared check metric")),
        value: MetricValue::Number { value, unit },
    }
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
    options: Option<culprit_model::AdviceFragment>,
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
    dead: Option<f64>,
    trigger: f64,
    factor: f64,
}

/// A table whose storage parameters switch autovacuum off.
#[derive(Clone)]
pub struct Disabled<'s> {
    table: &'s TableStat,
    setting: crate::checks::DisabledAutovacuum<'s>,
    live: f64,
    dead: f64,
}

fn decide<'s>(snapshot: &'s SnapshotBase, holders: &[OpenTransaction]) -> Vec<DeadRows<'s>> {
    let fields = snapshot.fields();
    let backlogs: Vec<_> = fields
        .tables
        .iter()
        .filter_map(|table| backlog(table, &fields.settings, fields.taken_at.as_str(), holders))
        .collect();
    let behind: Vec<String> = backlogs.iter().map(|b| b.table.qualified()).collect();
    let mut out: Vec<DeadRows<'_>> = backlogs.into_iter().map(DeadRows::Backlog).collect();
    out.extend(large_table_autovacuum_scale(snapshot, &behind).into_iter().map(DeadRows::ScaleFactor));
    out.extend(disabled_autovacuum(snapshot, &behind).into_iter().map(DeadRows::Disabled));
    out
}

fn backlog<'s>(
    t: &'s TableStat,
    settings: &[Setting],
    taken_at: &str,
    holders: &[OpenTransaction],
) -> Option<Backlog<'s>> {
    let live = t.rows.filter(|n| n.is_finite() && *n >= 0.0)?;
    let dead = t.dead_rows.filter(|n| n.is_finite() && *n >= 10_000.0)?;
    // A busy table reaches its trigger (by default 20% of it dead) between every two autovacuum runs: that is
    // autovacuum's rhythm. Past twice the trigger it is behind; with autovacuum off for the table, any real pile of
    // dead rows stays.
    let maintenance = Autovacuum::new(autovacuum::options(t), settings);
    let trigger = maintenance.vacuum_trigger(live);
    let limit = trigger.map_or(live * 0.2, |tr| tr * DEAD_MARGIN);
    if !limit.is_finite() || dead < limit {
        return None;
    }
    let ratio = dead / (live + dead).max(1.0);
    let last = t
        .last_vacuum
        .as_deref()
        .and_then(|date| {
            let start = format::epoch_seconds(date)?;
            let finish = format::epoch_seconds(taken_at)?;
            Some((finish - start) / 86_400.0)
        })
        .filter(|days| *days >= 0.0);
    // A recent vacuum and a dead-row estimate do not prove a blocked horizon: writes may have followed it.
    let recent_vacuum = last.is_some_and(|d| d * 24.0 < 1.0);
    let holder = (!holders.is_empty()).then_some(holders);
    let cause = match (trigger, holder) {
        (Some(_), Some(h)) => Cause::Held(h.to_vec()),
        (Some(_), None) if recent_vacuum => Cause::RecentVacuum,
        (Some(tr), None) => Cause::Behind(tr),
        (None, _) => Cause::Off,
    };
    // Sooner, never later: a table already set below 0.02 keeps its own factor.
    let factor = maintenance.vacuum_scale();
    let options = match (factor > 0.02, trigger.is_none()) {
        (true, true) => Some(sql::ENABLE_VACUUM_SOONER),
        (true, false) => Some(sql::VACUUM_SOONER),
        (false, true) => Some(sql::ENABLE_VACUUM),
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
        severity: if autovacuum::table_disabled(autovacuum::options(t)) {
            Severity::High
        } else if ratio >= 0.5 && dead >= 1_000_000.0 {
            Severity::Medium
        } else {
            Severity::Low
        },
    })
}

/// A large table with measured churn can benefit from a lower vacuum threshold.
/// Skip tables already covered by a backlog or the server configuration check.
fn large_table_autovacuum_scale<'s>(snapshot: &'s SnapshotBase, behind: &[String]) -> Vec<ScaleFactor<'s>> {
    let server_scale = snapshot.setting(autovacuum::SCALE_FACTOR).and_then(|s| s.value.trim().parse::<f64>().ok());
    snapshot
        .fields()
        .tables
        .iter()
        .filter_map(|t| {
            if t.partition_of.is_some() {
                return None;
            }
            let live = t.rows.filter(|rows| rows.is_finite() && *rows >= LARGE_TABLE_ROWS)?;
            let dead = t.dead_rows.filter(|rows| rows.is_finite() && *rows >= 0.0);
            let busy = dead.is_some_and(|rows| rows >= BUSY_DEAD_ROWS)
                || autovacuum::measured_churn(t).is_some_and(|changes| changes >= BUSY_CHANGES);
            if !busy {
                return None;
            }
            let table_name = t.qualified();
            if behind.contains(&table_name) {
                return None;
            }
            if autovacuum::server_scale_applies(t, server_scale) {
                return None;
            }
            let maintenance = Autovacuum::new(autovacuum::options(t), &snapshot.fields().settings);
            let trigger = maintenance.reducible_trigger(live)?;
            let factor = maintenance.vacuum_scale();
            if factor < HIGH_SCALE || trigger < HIGH_TRIGGER {
                return None;
            }
            Some(ScaleFactor { table: t, live, dead, trigger, factor })
        })
        .collect()
}

/// PostgreSQL tables where per-table `autovacuum_enabled` (or `toast.autovacuum_enabled`) was explicitly set to
/// `false` / `off` in `reloptions`.
fn disabled_autovacuum<'s>(snapshot: &'s SnapshotBase, behind: &[String]) -> Vec<Disabled<'s>> {
    snapshot
        .fields()
        .tables
        .iter()
        .filter_map(|t| {
            let table_name = t.qualified();
            // A table whose main heap already has a backlog finding includes `autovacuum_enabled = true` in that
            // finding's fix; a separate finding only when it hasn't one or `toast.autovacuum_enabled` is off.
            let has_main_dead_rows = behind.iter().any(|b| b.eq_ignore_ascii_case(&table_name));
            let setting = crate::checks::disabled_autovacuum(t, has_main_dead_rows)?;
            Some(Disabled { table: t, setting, live: t.rows.unwrap_or(0.0), dead: t.dead_rows.unwrap_or(0.0) })
        })
        .collect()
}

fn verdict(case: &DeadRows<'_>) -> Verdict {
    let (severity, actionability) = match case {
        DeadRows::Backlog(row) => (row.severity, Actionability::default()),
        DeadRows::ScaleFactor(_) => (Severity::Low, Actionability::OptionalImprovement),
        DeadRows::Disabled(row) => return row.setting.verdict,
    };
    Verdict { category: Category::Maintenance, severity, confidence: Confidence::High, actionability }
}

fn evidence(case: DeadRows<'_>) -> Decision<DeadRows<'_>> {
    let dead = |count| numeric(key!("check.dead_rows.metric.dead"), count, Unit::Rows);
    let live = |count| numeric(key!("check.dead_rows.metric.live"), count, Unit::Rows);
    let trigger = |count| numeric(key!("check.dead_rows.metric.trigger"), count, Unit::Rows);
    let (name, key, metrics, catalog_ref, score) = match &case {
        DeadRows::Backlog(row) => {
            let name = row.table.qualified();
            let mut metrics = vec![
                dead(row.dead),
                live(row.live),
                numeric(key!("check.dead_rows.metric.dead_share"), row.ratio, Unit::Ratio),
            ];
            metrics.extend(row.trigger.map(trigger));
            let catalog_ref =
                CatalogObjectRef::Table { schema: row.table.schema.clone(), table: row.table.name.clone() };
            (
                name.clone(),
                name,
                metrics,
                Some(catalog_ref),
                ScoreBasis::Explicit(severity_score(row.severity) + row.ratio * 10.0),
            )
        }
        DeadRows::ScaleFactor(row) => {
            let name = row.table.qualified();
            let mut metrics = vec![live(row.live)];
            metrics.extend(row.dead.map(dead));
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
    let mut decision = Decision {
        case,
        subject_key: key,
        subject: Subject { kind: SubjectKind::Table, name },
        evidence: Evidence::default(),
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
    };
    if let Some(catalog_ref) = catalog_ref {
        decision.facts.cause = Some(FindingCause::DeadRows);
        if matches!(decision.case, DeadRows::Backlog(Backlog { cause: Cause::Behind(_) | Cause::Off, .. })) {
            decision.facts.fix_kind = Some(culprit_model::finding::FixActionKind::RefreshStatistics);
        }
        decision.facts.catalog_refs.push(catalog_ref);
    }
    decision.evidence.impact.score = score;
    decision.evidence.metrics = metrics;
    decision
}

fn words(case: &DeadRows<'_>) -> Words {
    match case {
        DeadRows::Backlog(row) => backlog_words(row),
        DeadRows::ScaleFactor(row) => scale_words(row),
        DeadRows::Disabled(row) => disabled_words(row),
    }
}

fn backlog_words(b: &Backlog<'_>) -> Words {
    let t = b.table;
    let table_name = t.qualified();
    let mut words = Words {
        title: t!("check.dead_rows.title", share = format::percent(b.ratio), table = &t.name),
        ..Words::default()
    };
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
        LastVacuum::On(date) => t!("check.dead_rows.summary.vacuumed_on", date = date.get(..10).unwrap_or(date)),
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
    words.fix = Some(match b.cause {
        Cause::Held(_) => Fix { summary: t!("check.dead_rows.fix.held"), sql: None, cost: None },
        Cause::RecentVacuum => Fix { summary: t!("check.dead_rows.fix.recent_vacuum"), sql: None, cost: None },
        Cause::Behind(_) | Cause::Off => Fix {
            summary: t!("check.dead_rows.fix.vacuum"),
            sql: Some(vacuum(t, b.options)),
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

fn scale_words(s: &ScaleFactor<'_>) -> Words {
    let t = s.table;
    let table_name = t.qualified();
    let mut words = Words {
        impact_label: t!("check.dead_rows.scale_factor.impact", trigger = format::count(s.trigger)),
        ..Words::default()
    };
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
        factor = format::percent(s.factor),
        trigger = format::count(s.trigger)
    );
    words.metric_labels.push(t!("check.dead_rows.metric.live"));
    if s.dead.is_some() {
        words.metric_labels.push(t!("check.dead_rows.metric.dead"));
    }
    words.metric_labels.push(t!("check.dead_rows.metric.trigger"));
    words.fix = Some(Fix {
        summary: t!("check.dead_rows.scale_factor.fix", table = &table_name),
        sql: crate::maintenance_advice::lower_vacuum_scale([t]),
        cost: Some(t!("check.dead_rows.scale_factor.fix_cost")),
    });
    words.verify = vec![t!("check.dead_rows.scale_factor.verify", table = &table_name)];
    words
}

fn disabled_words(d: &Disabled<'_>) -> Words {
    let t = d.table;
    let table_name = t.qualified();
    let param = d.setting.parameter();
    let mut words = d.setting.words(t);
    words.impact_label = t!("check.dead_rows.disabled.impact", param = param);
    if d.live > 0.0 {
        words.metric_labels.push(t!("check.dead_rows.metric.live"));
    }
    if d.dead > 0.0 {
        words.metric_labels.push(t!("check.dead_rows.metric.dead"));
    }
    words.fix = Some(Fix {
        summary: t!("check.dead_rows.disabled.fix", table = &table_name, param = param),
        sql: Some(alter_table(t, if d.setting.toast { sql::RESET_TOAST_VACUUM } else { sql::RESET_VACUUM })),
        cost: Some(t!("check.dead_rows.disabled.fix_cost")),
    });
    words.verify =
        vec![t!("check.dead_rows.disabled.verify", param = param, option = d.setting.option, table = &table_name)];
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cleanup_holder_explains_a_measured_backlog_even_after_a_recent_vacuum() {
        let mut table: TableStat = serde_json::from_value(serde_json::json!({
            "schema":"shop","name":"orders","has_primary_key":true,"rows":100_000.0,
            "last_vacuum":"2026-09-10T10:45:00Z"
        }))
        .unwrap();
        let taken_at = "2026-09-10T11:00:00Z";
        let holder = OpenTransaction { session: "42".into(), ..Default::default() };
        let observed = [holder];
        assert!(backlog(&table, &[], taken_at, &observed).is_none());
        table.dead_rows = Some(50_000.0);
        assert!(matches!(backlog(&table, &[], taken_at, &[]).unwrap().cause, Cause::RecentVacuum));
        assert!(
            matches!(backlog(&table,&[], taken_at, &observed).unwrap().cause, Cause::Held(holders) if holders == observed)
        );
    }
}

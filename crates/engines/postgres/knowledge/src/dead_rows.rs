//! PostgreSQL autovacuum findings grounded in table measurements and qualified cleanup horizons.

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan,
    ScoreBasis, Verdict, Wording, Words, evidence::Requirement, maintenance::cleanup_holders_phrase, severity_score,
};
use culprit_model::catalog::TableStat;
use culprit_model::finding::{
    Actionability, CatalogObjectRef, Category, Confidence, FindingCause, Subject, SubjectKind,
};
use culprit_model::resources::OpenTransaction;
use culprit_model::{
    Capability, CheckId, EngineId, Fix, MetricKey, Result, Severity, SnapshotBase, Unit, format, key, t,
};

static APPLICABLE_ENGINES: &[EngineId] = &[culprit_postgres_portable::ID];
const DEAD_MARGIN: f64 = 2.0;

pub struct DeadRowsDiagnosis {
    declaration: CheckDecl,
    holders: Contributed<Vec<OpenTransaction>>,
}

impl DeadRowsDiagnosis {
    pub fn bind(id: CheckId, holders: Contributed<Vec<OpenTransaction>>) -> Self {
        let mut declaration = CheckDecl::new(id, Category::Maintenance);
        declaration.applicability = Applicability::Engines(APPLICABLE_ENGINES);
        declaration.capabilities = &[Capability::TableStats];
        declaration.requires = &[
            Requirement::Source("settings"),
            Requirement::Observed(|scan| scan.base().fields().tables.iter().any(|table| table.dead_rows.is_some())),
        ];
        Self { declaration, holders }
    }
}

impl Diagnosis for DeadRowsDiagnosis {
    type Case<'s> = DeadRows<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let holders = scan.contribution(&self.holders)?;
        Ok(decide(scan.base(), holders).into_iter().map(evidence).collect())
    }

    fn verdict(&self, case: &DeadRows<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &DeadRows<'_>) -> Words {
        words(case, |schema, table| wording.qualified_name(&[schema, table]))
    }
}

culprit_check_kit::diagnose!(DeadRowsDiagnosis);

fn numeric(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("declared check metric")),
        value: MetricValue::Number { value, unit },
    }
}

fn autovacuum_setting(snapshot: &SnapshotBase, table: &TableStat, name: &str) -> Option<f64> {
    table
        .storage
        .as_ref()
        .and_then(|storage| storage.option(name))
        .or_else(|| snapshot.setting(name).and_then(|setting| setting.value.trim().parse().ok()))
}

fn vacuum_trigger(snapshot: &SnapshotBase, table: &TableStat, live: f64) -> Option<f64> {
    let disabled = table.storage.as_ref().is_some_and(|storage| storage.autovacuum_off())
        || snapshot.setting("autovacuum").is_some_and(|setting| !matches!(setting.value.trim(), "on" | "true" | "1"));
    autovacuum_trigger(AutovacuumTask::Vacuum, live, disabled, |name| autovacuum_setting(snapshot, table, name))
}

/// The owner uses the same automatic-maintenance thresholds for vacuum and statistics.
#[derive(Clone, Copy)]
pub enum AutovacuumTask {
    Vacuum,
    Analyze,
}

pub fn autovacuum_trigger(
    task: AutovacuumTask,
    live: f64,
    disabled: bool,
    option: impl Fn(&str) -> Option<f64>,
) -> Option<f64> {
    if disabled {
        return None;
    }
    let (threshold, factor, default_factor) = match task {
        AutovacuumTask::Vacuum => ("autovacuum_vacuum_threshold", "autovacuum_vacuum_scale_factor", 0.2),
        AutovacuumTask::Analyze => ("autovacuum_analyze_threshold", "autovacuum_analyze_scale_factor", 0.1),
    };
    let trigger = option(threshold).unwrap_or(50.0) + option(factor).unwrap_or(default_factor) * live;
    let cap = match task {
        AutovacuumTask::Vacuum => option("autovacuum_vacuum_max_threshold").filter(|maximum| *maximum >= 0.0),
        AutovacuumTask::Analyze => None,
    };
    Some(cap.map_or(trigger, |maximum| trigger.min(maximum)))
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

fn decide<'s>(snapshot: &'s SnapshotBase, holders: &[OpenTransaction]) -> Vec<DeadRows<'s>> {
    let backlogs: Vec<Backlog<'_>> =
        snapshot.fields().tables.iter().filter_map(|table| backlog(snapshot, table, holders)).collect();
    let behind: Vec<String> = backlogs.iter().map(|b| b.table.qualified()).collect();
    let mut out: Vec<DeadRows<'_>> = backlogs.into_iter().map(DeadRows::Backlog).collect();
    out.extend(large_table_autovacuum_scale(snapshot, &behind).into_iter().map(DeadRows::ScaleFactor));
    out.extend(disabled_autovacuum(snapshot, &behind).into_iter().map(DeadRows::Disabled));
    out
}

fn backlog<'s>(snapshot: &'s SnapshotBase, t: &'s TableStat, holders: &[OpenTransaction]) -> Option<Backlog<'s>> {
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
    let last = t
        .last_vacuum
        .as_deref()
        .and_then(|date| {
            let start = format::epoch_seconds(date)?;
            let finish = format::epoch_seconds(snapshot.fields().taken_at.as_str())?;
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
fn large_table_autovacuum_scale<'s>(snapshot: &'s SnapshotBase, behind: &[String]) -> Vec<ScaleFactor<'s>> {
    let server_scale =
        snapshot.setting("autovacuum_vacuum_scale_factor").and_then(|s| s.value.trim().parse::<f64>().ok());
    snapshot
        .fields()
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

fn verdict(case: &DeadRows<'_>) -> Verdict {
    let (severity, actionability) = match case {
        DeadRows::Backlog(row) => (row.severity, Actionability::default()),
        DeadRows::ScaleFactor(_) => (Severity::Low, Actionability::OptionalImprovement),
        DeadRows::Disabled(row) => (row.severity, Actionability::NeedsAttention),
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
    let mut words = Words { impact_label: t!("check.dead_rows.disabled.impact", param = param), ..Words::default() };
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

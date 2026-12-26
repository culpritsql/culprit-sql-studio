//! PostgreSQL autovacuum findings grounded in table measurements and qualified cleanup horizons.

use crate::PostgresCheck;
use std::sync::LazyLock;

use crate::autovacuum::{self, VacuumAdjustment, VacuumBacklog, VacuumDecision, VacuumPolicy};
use crate::maintenance_advice::{alter_table, vacuum};
use crate::settings::cohort::PostgresConfigurationAdvice;
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan,
    ScoreBasis, Verdict, Wording, Words, WorstCases,
    evidence::requirements::{Requirement, TableMeasure},
    maintenance::cleanup_holders_phrase,
    severity_score,
};
use culprit_model::catalog::TableStat;
use culprit_model::finding::{
    Actionability, CatalogObjectRef, Category, Confidence, FindingCause, Subject, SubjectKind,
};
use culprit_model::resources::OpenTransaction;
use culprit_model::{Capability, Fix, MetricKey, Result, Severity, SnapshotBase, Unit, format, key, t};
use culprit_postgres_portable::advice_fragments as sql;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        PostgresCheck::DeadRows,
        Category::Maintenance,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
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
    configuration: Option<Contributed<PostgresConfigurationAdvice>>,
}

impl DeadRowsDiagnosis {
    pub fn bind(holders: Contributed<Vec<OpenTransaction>>) -> Self {
        Self { holders, configuration: None }
    }

    pub fn with_configuration(mut self, configuration: Option<Contributed<PostgresConfigurationAdvice>>) -> Self {
        self.configuration = configuration;
        self
    }
}

impl Diagnosis for DeadRowsDiagnosis {
    type Case<'s> = DeadRows<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let holders = scan.contribution(&self.holders)?;
        let configuration = self.configuration.as_ref().map(|read| scan.contribution(read)).transpose()?;
        Ok(decide(scan.base(), holders, configuration).into_iter().map(evidence).collect())
    }

    /// Where autovacuum can't keep up, or its server-wide setting fits none of the large tables, one habit is behind all of
    /// them.
    fn list(&self, case: &DeadRows<'_>) -> Option<WorstCases> {
        Some(match case {
            DeadRows::Backlog(_) => WorstCases { most: 20, of: "backlog" },
            DeadRows::ScaleFactor(_) => WorstCases { most: 5, of: "scale-factor" },
            DeadRows::Disabled(_) => WorstCases { most: 20, of: "disabled" },
        })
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
}

impl Disabled<'_> {
    fn live(&self) -> Option<f64> {
        autovacuum::measured_rows(self.table.rows)
    }

    fn dead(&self) -> Option<f64> {
        autovacuum::measured_rows(self.table.dead_rows)
    }
}

fn decide<'s>(
    snapshot: &'s SnapshotBase,
    holders: &[OpenTransaction],
    configuration: Option<&PostgresConfigurationAdvice>,
) -> Vec<DeadRows<'s>> {
    let fields = snapshot.fields();
    let policy = VacuumPolicy::new(&fields.settings, configuration);
    if !policy.active() {
        return Vec::new();
    }
    let mut backlogs = Vec::new();
    let mut scales = Vec::new();
    let mut disabled = Vec::new();
    for table in &fields.tables {
        let assessment = policy.assess(table);
        // Keep the table identity intact, including case and dots in quoted identifiers.
        if let Some(setting) =
            crate::checks::disabled_autovacuum(table, matches!(assessment, Some(VacuumDecision::Backlog(_))))
        {
            disabled.push(Disabled { table, setting });
        }
        match assessment {
            Some(VacuumDecision::Backlog(measurement)) => {
                backlogs.push(backlog(table, measurement, fields.taken_at.as_str(), holders));
            }
            Some(VacuumDecision::TableScale { live, dead, trigger, factor }) => {
                scales.push(ScaleFactor { table, live, dead, trigger, factor });
            }
            Some(VacuumDecision::ServerScale { .. }) | None => {}
        }
    }
    backlogs.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| b.dead.total_cmp(&a.dead)));
    scales.sort_by(|a, b| b.live.total_cmp(&a.live));
    let size = |row: &Disabled<'_>| row.live().unwrap_or(0.0);
    disabled.sort_by(|a, b| {
        let by_severity = b.setting.verdict.severity.cmp(&a.setting.verdict.severity);
        by_severity.then_with(|| size(b).total_cmp(&size(a)))
    });
    let backlogs = backlogs.into_iter().map(DeadRows::Backlog);
    let others = scales.into_iter().map(DeadRows::ScaleFactor).chain(disabled.into_iter().map(DeadRows::Disabled));
    backlogs.chain(others).collect()
}

fn backlog<'s>(
    t: &'s TableStat,
    measurement: VacuumBacklog,
    taken_at: &str,
    holders: &[OpenTransaction],
) -> Backlog<'s> {
    let VacuumBacklog { live, dead, trigger, assumed, adjustment } = measurement;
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
    let options = adjustment.map(|change| match change {
        VacuumAdjustment::Enable => sql::ENABLE_VACUUM,
        VacuumAdjustment::LowerScale => sql::VACUUM_SOONER,
        VacuumAdjustment::EnableAndLowerScale => sql::ENABLE_VACUUM_SOONER,
    });
    Backlog {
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
        } else if ratio >= 0.5 && dead >= 1_000_000.0 && !assumed {
            Severity::Medium
        } else {
            Severity::Low
        },
    }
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
            let metrics = [row.live().map(live), row.dead().map(dead)].into_iter().flatten().collect();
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
            times = format::digits(format!("{:.1}", b.dead / tr.max(1.0)))
        ),
        Cause::Off => t!("check.dead_rows.summary.off"),
    });
    summary.push(match b.last_vacuum {
        LastVacuum::DaysAgo(days) => {
            t!("check.dead_rows.summary.vacuumed_ago", ago = format::duration(days * 86_400_000.0))
        }
        LastVacuum::On(date) => {
            t!("check.dead_rows.summary.vacuumed_on", date = format::moment(date.get(..10).unwrap_or(date)))
        }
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
            summary: if b.options.is_some() {
                t!("check.dead_rows.fix.vacuum")
            } else {
                t!("check.dead_rows.fix.vacuum_only")
            },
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
    if d.live().is_some() {
        words.metric_labels.push(t!("check.dead_rows.metric.live"));
    }
    if d.dead().is_some() {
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
    use culprit_check_kit::test_support::ScanFixture;

    #[test]
    fn a_disabled_table_keeps_measured_zeroes_without_inventing_missing_rows() {
        let mut table: TableStat = serde_json::from_value(serde_json::json!({
            "schema":"shop","name":"orders","has_primary_key":true
        }))
        .unwrap();
        table.storage.get_or_insert_default().options = vec!["autovacuum_enabled=off".into()];
        for (live, dead, expected) in [
            (None, None, 0),
            (Some(0.0), None, 1),
            (None, Some(0.0), 1),
            (Some(0.0), Some(0.0), 2),
            (Some(-1.0), Some(f64::INFINITY), 0),
        ] {
            table.rows = live;
            table.dead_rows = dead;
            let setting = crate::checks::disabled_autovacuum(&table, false).unwrap();
            let case = DeadRows::Disabled(Disabled { table: &table, setting });
            assert_eq!(words(&case).metric_labels.len(), expected);
            assert_eq!(evidence(case).evidence.metrics.len(), expected);
        }
    }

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
        let policy = VacuumPolicy::new(&[], None);
        assert!(policy.assess(&table).is_none());
        table.dead_rows = Some(50_000.0);
        let cause = |holders: &[OpenTransaction]| {
            let Some(VacuumDecision::Backlog(measured)) = policy.assess(&table) else {
                panic!("expected a measured backlog")
            };
            backlog(&table, measured, taken_at, holders).cause
        };
        assert!(matches!(cause(&[]), Cause::RecentVacuum));
        assert!(matches!(cause(&observed), Cause::Held(holders) if holders == observed));
    }

    /// Each kind is cut on its own, so tables that wait for a vacuum never hide one that has none. The others keep their
    /// IDs, so nobody takes them for fixed.
    #[test]
    fn a_server_that_falls_behind_lists_its_worst_tables_and_not_all_of_them() {
        let fixture = (0..25_u32).fold(ScanFixture::shipped(&culprit_postgres_portable::PROFILE), |scan, at| {
            let size = f64::from(at + 1);
            let busy = |table: &mut TableStat| {
                (table.rows, table.updates) = (Some(6_000_000.0 + size), Some(300_000.0));
            };
            let behind = |table: &mut TableStat| {
                (table.rows, table.dead_rows) = (Some(100_000.0), Some(50_000.0 + size));
            };
            let off = |table: &mut TableStat| {
                table.rows = Some(size);
                table.storage.get_or_insert_default().options = vec!["autovacuum_enabled=off".into()];
            };
            scan.table(&format!("behind{at:02}"), behind)
                .table(&format!("busy{at:02}"), busy)
                .table(&format!("off{at:02}"), off)
        });
        let fixture = fixture.setting("autovacuum", "on").admit();
        let check = DeadRowsDiagnosis::bind(fixture.contributed(Vec::new()));
        let found = culprit_check_kit::Check::run(&check, &fixture.scan()).unwrap();
        let listed = |kind: &str| {
            let of_kind = found.listed.iter().map(|finding| finding.subject.name.clone());
            of_kind.filter(|name| name.contains(kind)).collect::<Vec<_>>()
        };
        assert_eq!(["behind", "busy", "off"].map(|kind| listed(kind).len()), [20, 5, 20]);
        assert!(listed("behind")[0].ends_with("behind24") && listed("behind")[19].ends_with("behind05"));
        assert!(listed("busy")[0].ends_with("busy24") && listed("busy")[4].ends_with("busy20"));
        assert!(listed("off")[0].ends_with("off24") && listed("off")[19].ends_with("off05"));
        assert_eq!(found.unlisted.len(), 5 + 20 + 5);
    }
}

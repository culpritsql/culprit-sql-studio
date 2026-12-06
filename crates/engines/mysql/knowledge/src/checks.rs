//! MySQL and MariaDB checks over qualified catalog and measured evidence. Selection of plan and
//! workload ownership happens at admission. Wording reads the selected case, not a Core snapshot.

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording, Words,
    evidence::{RateBasis, Requirement},
};

use culprit_model::{
    CheckId, Fix, Result, Severity, Unit, catalog_key,
    finding::{Actionability, Category, Confidence, DashboardSignalSlot, QueryRef, Subject, SubjectKind},
    format, t,
};

use crate::galera::ClusterHealth;

pub const CHECKS: &[&str] = &["config", "cluster-health", "missing-histogram", "row-lock-waits"];
const MINUTE_MS: f64 = 60_000.0;

fn subject(kind: SubjectKind, name: impl Into<String>) -> Subject {
    Subject { kind, name: name.into() }
}

mod config;
pub use config::ConfigDiagnosis;

fn counter_hours(hours: Option<f64>) -> Option<f64> {
    hours.filter(|hours| hours.is_finite() && *hours >= culprit_model::workload::RATE_MIN_HOURS)
}

pub struct ClusterNode {
    health: ClusterHealth,
    unavailable: bool,
    paused: Option<f64>,
}

impl ClusterNode {
    fn verdict(&self) -> (Severity, Actionability) {
        if self.unavailable {
            (Severity::Medium, Actionability::NeedsAttention)
        } else {
            (Severity::Low, Actionability::Information)
        }
    }
}

fn decide_cluster_reading(health: ClusterHealth) -> Option<ClusterNode> {
    let unavailable =
        health.ready == Some(false) || health.connected == Some(false) || health.primary_component == Some(false);
    let paused = health.flow_control_paused.filter(|ratio| ratio.is_finite() && (0.0..=1.0).contains(ratio));
    (unavailable || paused.is_some_and(|ratio| ratio >= 0.1)).then_some(ClusterNode { health, unavailable, paused })
}

pub struct ClusterHealthDiagnosis {
    declaration: CheckDecl,
    health: Contributed<Option<ClusterHealth>>,
}

impl ClusterHealthDiagnosis {
    pub fn bind(health: Contributed<Option<ClusterHealth>>) -> Self {
        let mut declaration =
            CheckDecl::new(CheckId::parse("cluster-health").expect("declared check ID"), Category::Configuration);
        declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
        declaration.requires = &[Requirement::Source(crate::reads::sources::CLUSTER_HEALTH.name)];
        declaration.dashboard_slot = Some(DashboardSignalSlot::OperationalHealth);
        Self { declaration, health }
    }
}

impl Diagnosis for ClusterHealthDiagnosis {
    type Case<'s> = ClusterNode;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let health = scan.contribution(&self.health)?.clone();
        let database = &scan.server().database;
        Ok(health
            .and_then(decide_cluster_reading)
            .map(|node| Decision {
                subject_key: database.clone(),
                subject: subject(SubjectKind::Database, database),
                evidence: Evidence {
                    metrics: node
                        .paused
                        .into_iter()
                        .map(|paused| {
                            culprit_check_kit::workload_finding::number(
                                catalog_key!("check.cluster_health.metric.paused"),
                                paused,
                                Unit::Ratio,
                            )
                        })
                        .collect(),
                    ..Evidence::default()
                },
                facts: Default::default(),
                rate_basis: RateBasis::ObservedTotal,
                tense: Tense::Current,
                case: node,
            })
            .into_iter()
            .collect())
    }

    fn verdict(&self, case: &ClusterNode) -> Verdict {
        let (severity, actionability) = case.verdict();
        Verdict { severity, actionability, confidence: Confidence::High, category: Category::Configuration }
    }

    fn word(&self, _: &Wording<'_>, case: &ClusterNode) -> Words {
        cluster_health_words(case)
    }
}

culprit_check_kit::diagnose!(ClusterHealthDiagnosis);

#[cfg(test)]
pub(crate) fn cluster_check_words(row: &ClusterHealth) -> Option<(Words, Severity, Actionability)> {
    let node = decide_cluster_reading(row.clone())?;
    let (severity, actionability) = node.verdict();
    Some((cluster_health_words(&node), severity, actionability))
}

fn cluster_health_words(node: &ClusterNode) -> Words {
    let c = &node.health;
    Words {
        title: if node.unavailable {
            t!("check.cluster_health.title.unavailable")
        } else {
            t!("check.cluster_health.title.flow_control")
        },
        summary: [
            t!(
                "check.cluster_health.summary.status",
                ready = flag(c.ready),
                connected = flag(c.connected),
                primary = flag(c.primary_component)
            ),
            match c.local_state.as_deref() {
                Some(state) => t!("check.cluster_health.summary.local_state", state = state),
                None => t!("check.cluster_health.summary.local_state_unknown"),
            },
            if node.unavailable {
                t!("check.cluster_health.summary.unavailable")
            } else {
                t!("check.cluster_health.summary.flow_control")
            },
        ]
        .join(" "),
        impact_label: if node.unavailable {
            t!("check.cluster_health.impact.unavailable")
        } else {
            t!("check.cluster_health.impact.flow_control")
        },
        metric_labels: node.paused.into_iter().map(|_| t!("check.cluster_health.metric.paused")).collect(),
        fix: Some(Fix { summary: t!("check.cluster_health.fix"), sql: None, cost: None }),
        verify: vec![t!("check.cluster_health.verify")],
        ..Words::default()
    }
}

/// A status the node reports, as the summary's `select` reads it.
fn flag(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

#[derive(Clone)]
pub struct LockQuery {
    pub id: String,
    pub handle: culprit_check_kit::statement_handle::Handle,
    pub total_time_ms: f64,
    pub lock_time_ms: f64,
    /// From the admitted SQL grammar/isolation decision and the source's native lock-time semantics.
    pub eligible: bool,
}
pub struct LockInput<'s> {
    pub counter_hours: Option<f64>,
    pub waits: Option<f64>,
    pub waits_are_per_hour: bool,
    pub total_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub workload_hours: Option<f64>,
    pub workload_ms: Option<f64>,
    pub queries: &'s [LockQuery],
}

pub struct RowLockWaits {
    count: f64,
    total_ms: f64,
    avg_ms: f64,
    per_hour_ms: f64,
    share: Option<f64>,
    top: Option<LockQuery>,
    owns_top: bool,
    severity: Severity,
}

impl RowLockWaits {
    pub fn verdict(&self) -> Severity {
        self.severity
    }
}

pub fn decide_row_lock_waits(input: &LockInput<'_>) -> Option<RowLockWaits> {
    let hours = counter_hours(input.counter_hours)?;
    let waits = input.waits.filter(|v| v.is_finite() && *v >= 0.0)?;
    let total_ms = input.total_ms.filter(|v| v.is_finite() && *v >= 0.0)?;
    let avg_ms = input.avg_ms.filter(|v| v.is_finite() && *v >= 0.0)?;
    let count = if input.waits_are_per_hour { waits * hours } else { waits };
    let per_hour_ms = total_ms / hours;
    if per_hour_ms < MINUTE_MS {
        return None;
    }
    let share = counter_hours(input.workload_hours)
        .zip(input.workload_ms.filter(|total| total.is_finite() && *total > 0.0))
        .map(|(hours, total)| per_hour_ms / (total / hours));
    let top = input
        .queries
        .iter()
        .filter(|query| query.eligible && query.lock_time_ms.is_finite() && query.lock_time_ms > 0.0)
        .max_by(|a, b| a.lock_time_ms.total_cmp(&b.lock_time_ms))
        .map(|query| (query, query.lock_time_ms));
    let named =
        top.filter(|(query, ms)| query.total_time_ms > 0.0 && ms / query.total_time_ms >= 0.5).map(|(query, _)| query);
    let severity = if named.is_some() && (per_hour_ms >= 10.0 * MINUTE_MS || share.is_some_and(|share| share >= 0.1)) {
        Severity::Medium
    } else {
        Severity::Low
    };
    Some(RowLockWaits {
        count,
        total_ms,
        avg_ms,
        per_hour_ms,
        share,
        top: top.map(|(query, _)| query.clone()),
        owns_top: named.is_some(),
        severity,
    })
}

pub struct RowLockWaitsDiagnosis {
    declaration: CheckDecl,
    application_queries: Contributed<Vec<usize>>,
    handle: fn(&culprit_model::workload::QueryStat) -> culprit_check_kit::statement_handle::Handle,
}

impl RowLockWaitsDiagnosis {
    pub fn bind(
        application_queries: Contributed<Vec<usize>>,
        handle: fn(&culprit_model::workload::QueryStat) -> culprit_check_kit::statement_handle::Handle,
    ) -> Self {
        use culprit_model::resources::signal_id;
        let mut declaration =
            CheckDecl::new(CheckId::parse("row-lock-waits").expect("declared check ID"), Category::Queries);
        declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
        declaration.requires =
            &[Requirement::Observed(|scan| {
                scan.base().fields().pressure.as_ref().is_some_and(|p| {
                    p.signal(&culprit_model::MetricKey::from_static(signal_id::ROW_LOCK_AVG)).is_some()
                })
            })];
        Self { declaration, application_queries, handle }
    }
}

impl Diagnosis for RowLockWaitsDiagnosis {
    type Case<'s> = RowLockFinding;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        use culprit_model::resources::signal_id;
        let application_queries = scan.contribution(&self.application_queries)?;
        let fields = scan.base().fields();
        let Some(pressure) = &fields.pressure else { return Ok(Vec::new()) };
        let waits = pressure.signal(&culprit_model::MetricKey::from_static(signal_id::ROW_LOCK_WAITS));
        let workload = fields.workload.as_ref();
        let serializable = ["transaction_isolation", "tx_isolation"].into_iter().any(|name| {
            scan.base().setting(name).is_some_and(|setting| setting.value.to_ascii_uppercase().contains("SERIALIZABLE"))
        });
        let product = scan.engine().spec().product(&scan.server().product);
        let mut queries = Vec::new();
        for position in application_queries {
            let query = workload
                .and_then(|workload| workload.queries.get(*position))
                .ok_or(culprit_model::EngineRefusal::InvalidSource)?;
            let read_only = culprit_model::sql::reads_only_for_grammar(&query.text, scan.engine());
            if (read_only && !serializable)
                || crate::lock_capture::lock_time_counts_the_run(&fields.settings, query, product)
            {
                continue;
            }
            let lock_time_ms = query
                .waits
                .iter()
                .filter(|wait| wait.category == Some(culprit_model::waits::WaitClass::Lock))
                .filter_map(|wait| wait.wait_ms.filter(|ms| ms.is_finite() && *ms >= 0.0))
                .sum::<f64>();
            if lock_time_ms > 0.0 {
                queries.push(LockQuery {
                    id: query.id.clone(),
                    handle: (self.handle)(query),
                    total_time_ms: query.total_time_ms,
                    lock_time_ms,
                    eligible: true,
                });
            }
        }
        let Some(waits) = decide_row_lock_waits(&LockInput {
            counter_hours: pressure.uptime_hours,
            waits: waits.map(|s| s.value),
            waits_are_per_hour: waits.is_some_and(|s| s.unit == culprit_model::resources::SignalUnit::PerHour),
            total_ms: pressure
                .signal(&culprit_model::MetricKey::from_static(signal_id::ROW_LOCK_TIME))
                .map(|s| s.value),
            avg_ms: pressure.signal(&culprit_model::MetricKey::from_static(signal_id::ROW_LOCK_AVG)).map(|s| s.value),
            workload_hours: workload.and_then(culprit_model::workload::Workload::measurement_hours),
            workload_ms: workload.map(|w| w.total_time_ms),
            queries: &queries,
        }) else {
            return Ok(Vec::new());
        };
        let refs = waits
            .top
            .as_ref()
            .filter(|_| waits.owns_top)
            .map(|q| QueryRef { id: q.id.clone(), plan_node: None, note: None })
            .into_iter()
            .collect();
        let number = culprit_check_kit::workload_finding::number;
        let profile = scan.engine().spec();
        let product = profile.product(&scan.server().product).map_or_else(|| profile.label(), |p| p.label);
        Ok(vec![Decision {
            subject_key: "server".into(),
            subject: subject(SubjectKind::Database, &scan.server().database),
            evidence: Evidence {
                metrics: vec![
                    number(catalog_key!("check.row_lock_waits.metric.waits"), waits.count, Unit::Count),
                    number(catalog_key!("check.row_lock_waits.metric.time"), waits.total_ms, Unit::Ms),
                    number(catalog_key!("check.row_lock_waits.metric.average"), waits.avg_ms, Unit::Ms),
                ],
                queries: refs,
                ..Default::default()
            },
            facts: Default::default(),
            rate_basis: Default::default(),
            tense: Tense::Current,
            case: RowLockFinding { waits, product, uptime_hours: pressure.uptime_hours },
        }])
    }

    fn verdict(&self, case: &RowLockFinding) -> Verdict {
        Verdict {
            severity: case.waits.verdict(),
            confidence: Confidence::Medium,
            category: Category::Queries,
            actionability: Default::default(),
        }
    }

    fn word(&self, _: &Wording<'_>, case: &RowLockFinding) -> Words {
        row_lock_words(&case.waits, case.product, case.uptime_hours)
    }
}

culprit_check_kit::diagnose!(RowLockWaitsDiagnosis);

pub struct RowLockFinding {
    waits: RowLockWaits,
    product: &'static str,
    uptime_hours: Option<f64>,
}

fn row_lock_words(r: &RowLockWaits, engine: &str, uptime_hours: Option<f64>) -> Words {
    let total = total_wait(r.total_ms);
    let average = format::duration(r.avg_ms);
    let title = t!(
        "check.row_lock_waits.title",
        total = &total,
        since = uptime(engine, uptime_hours, false),
        average = &average
    );
    let since = uptime(engine, uptime_hours, true);
    let (count, per_hour) = (format::count(r.count), format::duration(r.per_hour_ms));
    let mut summary = vec![match r.share {
        Some(s) => t!(
            "check.row_lock_waits.summary.waits_share",
            since = since,
            count = count,
            total = &total,
            average = &average,
            per_hour = per_hour,
            share = format::percent(s.min(9.99))
        ),
        None => t!(
            "check.row_lock_waits.summary.waits",
            since = since,
            count = count,
            total = &total,
            average = &average,
            per_hour = per_hour
        ),
    }];
    if let Some(q) = &r.top {
        summary.push(t!(
            "check.row_lock_waits.summary.longest",
            query = q.handle.words(),
            time = format::duration(q.lock_time_ms)
        ));
    }
    summary.push(t!("check.row_lock_waits.summary.causes"));
    Words {
        title,
        summary: summary.join(" "),
        impact_label: t!("check.row_lock_waits.impact", per_hour = format::duration(r.per_hour_ms)),
        metric_labels: vec![
            t!("check.row_lock_waits.metric.waits"),
            t!("check.row_lock_waits.metric.time"),
            t!("check.row_lock_waits.metric.average"),
        ],
        caveats: vec![t!("check.row_lock_waits.caveat.server_wide", engine = engine)],
        fix: Some(Fix { summary: t!("check.row_lock_waits.fix"), sql: None, cost: None }),
        verify: vec![t!(
            "check.row_lock_waits.verify",
            waits = t!("core.dashboard.tile.waits"),
            now = t!("core.dashboard.tile.now")
        )],
        ..Words::default()
    }
}

fn uptime(engine: &str, uptime_hours: Option<f64>, opening: bool) -> String {
    match (uptime_hours, opening) {
        (Some(h), opening) if h >= 47.0 => {
            let n = (h / 24.0).round();
            if opening {
                t!("common.since_started.days_opening", engine = engine, n = n, days = format!("{n}"))
            } else {
                t!("common.since_started.days", engine = engine, n = n, days = format!("{n}"))
            }
        }
        (Some(h), opening) if h >= 1.5 => {
            let n = h.round();
            if opening {
                t!("common.since_started.hours_opening", engine = engine, n = n, hours = format!("{n}"))
            } else {
                t!("common.since_started.hours", engine = engine, n = n, hours = format!("{n}"))
            }
        }
        (Some(h), opening) => {
            let n = (h * 60.0).round().max(1.0);
            if opening {
                t!("common.since_started.minutes_opening", engine = engine, n = n, minutes = format!("{n}"))
            } else {
                t!("common.since_started.minutes", engine = engine, n = n, minutes = format!("{n}"))
            }
        }
        (None, false) => t!("common.since_started.unknown", engine = engine),
        (None, true) => t!("common.since_started.unknown_opening", engine = engine),
    }
}

fn total_wait(ms: f64) -> String {
    let seconds = (ms / 1_000.0).round();
    if !(60.0..3_600.0).contains(&seconds) {
        return format::duration(ms);
    }
    let (minutes, rest) = ((seconds / 60.0).floor(), seconds % 60.0);
    if rest == 0.0 { format!("{minutes:.0} min") } else { format!("{minutes:.0} min {rest:.0} s") }
}

pub fn stopped_replica_advice() -> String {
    t!("check.replica_lag.fix.stopped_mysql")
}

pub const CLEANUP_CHECK_WORDS: culprit_check_kit::maintenance::CleanupWords =
    culprit_check_kit::maintenance::CleanupWords {
        title: |session, open| culprit_model::t!("check.held_cleanup.title.mysql", session = session, open = open),
        summary: || culprit_model::t!("check.held_cleanup.summary.mysql"),
    };

/// Explain which native wait history the original scan could record.
pub fn wait_report_notes(server: &culprit_model::ServerInfo) -> Vec<String> {
    if !server.has(culprit_model::Capability::PerformanceSchema) {
        vec![t!(
            "view.waits.note.mysql_no_performance_schema",
            server = culprit_mysql_portable::PROFILE.server_policy(server).name(),
            now = t!("core.dashboard.tile.now")
        )]
    } else {
        vec![t!("view.waits.note.mysql", server = culprit_mysql_portable::PROFILE.server_policy(server).name())]
    }
}

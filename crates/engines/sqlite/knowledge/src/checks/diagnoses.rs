use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, Check, CheckDecl, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan,
    Verdict, Wording, Words, evidence::Requirement,
};
use culprit_model::{
    Capability, CheckId, Result, SectionProvenance, Severity, Unit,
    finding::{
        Actionability, Category, Confidence, DashboardSignalSlot, QueryRef, Subject, SubjectKind, WorkloadDependency,
    },
    format, t,
};

use super::{
    LargeWal, LogFailureReading, LoggedError, WAL_CHECK, assess_log_failure, decide_wal, logged_error_words, subject,
    wal_words,
};
use crate::{file::SqliteFileHealth, reads};

const LOGGED_ERRORS: &str = "logged-errors";
const DEFAULT_LOG_WINDOW_MINUTES: u32 = 24 * 60;

static WAL: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut check = declaration(WAL_CHECK, Category::Maintenance, DashboardSignalSlot::OperationalHealth);
    check.requires = &[Requirement::Source(reads::WAL_FILE)];
    check
});

static LOG_ERRORS: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut check = declaration(LOGGED_ERRORS, Category::Queries, DashboardSignalSlot::LoggedErrors);
    check.capabilities = &[Capability::QueryLog];
    check.requires = &[Requirement::Source(reads::QUERY_LOG)];
    check
});

fn declaration(id: &str, category: Category, slot: DashboardSignalSlot) -> CheckDecl {
    let mut check = CheckDecl::new(CheckId::parse(id).expect("registered check id"), category);
    check.applicability = Applicability::Engines(super::APPLICABLE_ENGINES);
    check.dashboard_slot = Some(slot);
    check
}

pub fn wal_declaration() -> &'static CheckDecl {
    &WAL
}
pub fn wal_title() -> String {
    t!("check.sqlite_wal.info.title")
}
pub fn wal_description() -> String {
    t!("check.sqlite_wal.info.description")
}
pub fn logged_errors_declaration() -> &'static CheckDecl {
    &LOG_ERRORS
}
pub fn logged_errors_title() -> String {
    t!("check.logged_errors.info.title")
}
pub fn logged_errors_description() -> String {
    t!("check.logged_errors.info.description")
}

pub const WAL_EVIDENCE_SOURCES: &[&str] = &[reads::WAL_FILE];

pub fn bind_wal<'a>(origin: SectionProvenance, sample: Option<&'a SqliteFileHealth>) -> impl Check + 'a {
    WalDiagnosis(Contributed::new(origin, sample))
}

struct WalDiagnosis<'a>(Contributed<Option<&'a SqliteFileHealth>>);

impl<'a> Diagnosis for WalDiagnosis<'a> {
    type Case<'s> = LargeWal<'a>;

    fn declaration(&self) -> &CheckDecl {
        wal_declaration()
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let sample = *scan.contribution(&self.0)?;
        let database = &scan.server().database;
        Ok(sample
            .and_then(|sample| decide_wal(sample.wal_bytes, scan.taken_at(), sample.before.as_ref()))
            .map(|case| {
                let metrics = vec![metric(
                    "check.sqlite_wal.metric.length",
                    MetricValue::Number { value: case.bytes, unit: Unit::Bytes },
                )];
                decision(case, database.clone(), subject(SubjectKind::Database, database), metrics)
            })
            .into_iter()
            .collect())
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: Category::Maintenance,
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: Actionability::Information,
        }
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        wal_words(case)
    }
}

culprit_check_kit::diagnose!(WalDiagnosis<'_>);

pub fn bind_logged_errors<'a>(origin: SectionProvenance, rows: Vec<LogFailureReading<'a>>) -> impl Check + 'a {
    LogDiagnosis(Contributed::new(origin, rows))
}

struct LogDiagnosis<'a>(Contributed<Vec<LogFailureReading<'a>>>);

impl<'a> Diagnosis for LogDiagnosis<'a> {
    type Case<'s> = LoggedError<'a>;

    fn declaration(&self) -> &CheckDecl {
        logged_errors_declaration()
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let rows = scan.contribution(&self.0)?;
        let fields = scan.base().fields();
        let now = format::epoch_seconds(scan.taken_at().as_str());
        let minutes = match fields.scan_request.as_ref() {
            Some(request) => {
                culprit_model::snapshot_options::SnapshotOptions::default()
                    .with_window_minutes(request.window_minutes)?
                    .window_minutes
            }
            None => DEFAULT_LOG_WINDOW_MINUTES,
        };
        let window_seconds = f64::from(minutes) * 60.0;
        Ok(rows
            .iter()
            .filter_map(|row| assess_log_failure(*row, now, window_seconds))
            .map(|case| {
                let row = case.failure;
                let query = fields.workload.as_ref().and_then(|workload| workload.query(row.query_id));
                let metrics = vec![
                    metric("check.logged_errors.metric.code", MetricValue::Text(row.code.into())),
                    metric("check.logged_errors.metric.statement", MetricValue::Text(row.statement.into())),
                    metric(
                        "check.logged_errors.metric.records",
                        MetricValue::Number { value: row.count, unit: Unit::Count },
                    ),
                ];
                let mut found = decision(
                    case,
                    format!("{}:{}", row.query_id, row.code),
                    subject(SubjectKind::Query, row.query_id),
                    metrics,
                );
                found.facts.workload_dependency = Some(WorkloadDependency::Independent);
                found.evidence.queries = query
                    .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
                    .into_iter()
                    .collect();
                found
            })
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        let (severity, actionability) = case.verdict();
        Verdict { category: Category::Queries, severity, confidence: Confidence::High, actionability }
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        logged_error_words(case)
    }
}

culprit_check_kit::diagnose!(LogDiagnosis<'_>);

fn decision<T>(case: T, subject_key: String, subject: Subject, metrics: Vec<MetricEvidence>) -> Decision<T> {
    Decision {
        case,
        subject_key,
        subject,
        evidence: Evidence { metrics, ..Default::default() },
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
    }
}

fn metric(key: &str, value: MetricValue) -> MetricEvidence {
    MetricEvidence { key: Some(culprit_model::MetricKey::parse(key).expect("registered metric key")), value }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::Contributions;
    use culprit_model::{
        Coverage, Environment, Roster, ServerInfo, SnapshotBase, SnapshotBaseFields, UtcInstant,
        resources::{PopulationIntent, ScanRequestSummary},
    };

    #[test]
    fn logged_errors_refuses_zero_and_above_ceiling_request_windows_without_clamping() {
        let roster = Roster::new([&culprit_sqlite_portable::PROFILE], &[&crate::ID]).unwrap();
        let owner = roster.require(&crate::ID).unwrap();
        let taken_at = UtcInstant::parse("2026-10-15T12:00:00Z").unwrap();
        let origin = SectionProvenance {
            engine: crate::ID,
            scan_id: Some("00000000-0000-0000-0000-000000000001".into()),
            database: None,
            taken_at: taken_at.clone(),
        };
        let mut coverage = Coverage::default();
        let _ = coverage.read(&culprit_model::Source::QUERY_LOG, Ok::<_, culprit_model::Error>(()));
        for invalid_minutes in [0, culprit_model::window::MAX_WINDOW_MINUTES + 1] {
            let base = SnapshotBase::assemble(
                SnapshotBaseFields {
                    id: "00000000-0000-0000-0000-000000000001".into(),
                    connection: "fixture".into(),
                    environment: Environment::Development,
                    taken_at: taken_at.clone(),
                    duration_ms: 1.0,
                    server: ServerInfo {
                        engine: crate::ID,
                        product: "SQLite".into(),
                        version: "3.46.0".into(),
                        edition: None,
                        cloud: None,
                        platform: None,
                        database: "app.db".into(),
                        database_size_bytes: None,
                        started_at: None,
                        read_only_session: true,
                        capabilities: vec![Capability::QueryLog],
                        missing: vec![],
                    },
                    identity: None,
                    runtime_populations: None,
                    workload: None,
                    query_families: Vec::new(),
                    tables: Vec::new(),
                    indexes: Vec::new(),
                    columns: Vec::new(),
                    foreign_keys: Vec::new(),
                    missing_indexes: Vec::new(),
                    statistics: Vec::new(),
                    constraints: Vec::new(),
                    histograms: None,
                    settings: Vec::new(),
                    waits: Vec::new(),
                    resources: Vec::new(),
                    pressure: None,
                    deadlocks: None,
                    evictions_before: None,
                    sizes_before: None,
                    scan_request: Some(ScanRequestSummary {
                        window_minutes: invalid_minutes,
                        top_queries: 60,
                        plans: 25,
                        population: PopulationIntent::Default,
                        collect_shared_resources: false,
                        collect_request_memory: false,
                        collect_memory_failures: false,
                        collect_native_failures: false,
                        collect_session_memory: false,
                        collect_page_wait_targets: false,
                        collect_task_space: false,
                    }),
                    notes: Vec::new(),
                    sources: Vec::new(),
                },
                coverage.clone(),
            )
            .unwrap();
            let contributions = Contributions::default();
            let scan = Scan::open(&base, owner, &contributions).unwrap();
            let diagnosis = LogDiagnosis(Contributed::new(origin.clone(), Vec::new()));
            let err = diagnosis
                .decide(&scan)
                .err()
                .expect("out-of-range scan_request window_minutes must be refused without clamping");
            assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput, "minutes={invalid_minutes}");
        }
    }
}

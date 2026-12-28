use culprit_check_kit::{
    own_reports::{Refused, ReportContext},
    preparation::ordered,
};
use culprit_checks::{
    ledger::{Ledger, hours_to_follow},
    query_family::recorded::TEXT_RULES,
};
use culprit_model::{
    Engine, EngineId, GenericSection, NativeQueryIdentity, Roster, UtcInstant,
    derived_diagnosis::CollectedQueryPopulation,
    engine_access::EngineAccess,
    ledger::UtcHour,
    workload::{
        RuntimePopulationMembership,
        family::{StatementId, WorkExtent},
        heavy::{HeavyMeasure, HeavyStatement, HeavyWork},
    },
};
use culprit_mssql::{
    own_reports::{MssqlReport, MssqlReportKind},
    resources::instance::report::InstanceResourceReport,
};
use culprit_protocol::{RecordedHour, runtime_population::NativeRuntimePopulationCatalog};

pub(crate) mod captures;

pub(crate) fn engine(roster: &Roster, id: &EngineId) -> Engine {
    roster.require(id).expect("fixture owner must be admitted by its roster")
}

pub(crate) fn snapshot<'a>(roster: &'a Roster, wire: &'a crate::SnapshotDraft) -> crate::ResolvedSnapshot<'a> {
    crate::ResolvedSnapshot::resolve(wire, roster).expect("fixture snapshot engines must be admitted by its roster")
}

/// The shared copy of a snapshot, as another reader opens it.
pub(crate) fn shared(wire: &crate::SnapshotDraft) -> crate::SnapshotDraft {
    let roster = culprit_portable_roster::builtin_roster();
    let copy = crate::redact::redact_snapshot_in(&snapshot(&roster, wire)).unwrap();
    serde_json::from_slice(&serde_json::to_vec(&copy).unwrap()).unwrap()
}

pub(crate) fn plan<'a>(
    roster: &Roster,
    wire: &'a culprit_portable_roster::BuiltinPlan,
) -> culprit_portable_roster::PlanView<'a> {
    culprit_portable_roster::PlanView::resolve(wire, roster).expect("fixture plan owner must be admitted by its roster")
}

pub(crate) fn granted_advice(
    profile: &culprit_model::Profile,
    sql: Option<&culprit_model::AdviceSql>,
) -> Option<String> {
    sql.map(|advice| {
        culprit_model::present_advice(
            advice,
            culprit_model::AdviceDisclosure::Granted,
            profile.dialect(),
            profile.grammar(),
        )
        .expect("fixture advice must render under its admitted profile")
    })
}

pub(crate) fn granted_suggested(
    profile: &culprit_model::Profile,
    sql: Option<&culprit_model::SuggestedSql>,
) -> Option<String> {
    sql.map(|value| {
        culprit_model::present_suggested(
            value,
            culprit_model::AdviceDisclosure::Granted,
            profile.dialect(),
            profile.grammar(),
        )
        .expect("fixture SQL must render under its admitted profile")
    })
}

pub(crate) fn granted_fix(snapshot: &crate::SnapshotDraft, fix: &culprit_model::Fix) -> Option<String> {
    let owner = engine(&culprit_portable_roster::builtin_roster(), &snapshot.server.engine);
    granted_suggested(owner.spec(), fix.sql.as_ref())
}

pub(crate) fn plan_fixture(engine: culprit_model::EngineId) -> culprit_model::plan::PortablePlan {
    use culprit_model::Properties;
    use culprit_model::plan::{NodeKind, PlanKind, PlanNode, PortablePlan};

    PortablePlan {
        engine,
        kind: PlanKind::Estimated,
        statement: None,
        total_cost: 0.0,
        root: PlanNode {
            id: 1,
            names: Default::default(),
            op: "Scan".into(),
            kind: NodeKind::Scan,
            detail: None,
            object: None,
            index: None,
            seek_predicate: None,
            predicate: None,
            est_rows: 0.0,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: 0.0,
            self_cost: 0.0,
            act_time_ms: None,
            runtime: None,
            warnings: Vec::new(),
            props: Properties::new(),
            facts: Default::default(),
            children: Vec::new(),
        },
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props: Properties::new(),
        facts: Default::default(),
        raw: None,
        insights: None,
        view: None,
    }
}

/// Of a source whose statistics have no population dimension.
pub(crate) fn unpartitioned() -> NativeRuntimePopulationCatalog {
    NativeRuntimePopulationCatalog {
        source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
        membership: RuntimePopulationMembership::NativeCatalog,
        partitioned: false,
        requires_selection: false,
        populations: vec![],
    }
}

/// The hour from 11:00 on in which every run of this query failed, and what was known of it before.
pub(crate) fn failing_hour(query: NativeQueryIdentity) -> (RecordedHour, Ledger) {
    let [from, until] = ["2020-01-01T11:00:00Z", "2020-01-01T12:00:00Z"].map(|time| UtcInstant::parse(time).unwrap());
    let failures = HeavyWork {
        measure: HeavyMeasure::FailedRuns,
        own: 5,
        whole: 5,
        extent: WorkExtent::Exact,
        highest_before: 0,
        hours_read: 24,
        last: None,
        is_unusual: true,
    };
    let heavy = HeavyStatement {
        statement: StatementId::HashOnly { hash: "0123456789ABCDEF".into(), schema: None },
        text_rules: TEXT_RULES,
        hour: from.clone(),
        so_far: None,
        queries: vec![query],
        work: vec![failures],
    };
    let ledger = Ledger::of([], hours_to_follow(UtcHour::containing(&from)));
    let hour = RecordedHour::new(CollectedQueryPopulation::Unpartitioned, from, until);
    (RecordedHour { heavy: vec![heavy], ..hour }, ledger)
}

/// The report of this kind, where the scan has one.
pub(crate) fn own_report(sections: &crate::SectionSet, kind: crate::EngineReportKind) -> Option<&crate::EngineReport> {
    sections.engine_reports().find(|own| own.kind() == kind)
}

pub(crate) const DATABASE_PROPERTIES: crate::EngineReportKind =
    crate::EngineReportKind::Mssql(MssqlReportKind::DatabaseProperties);

/// What SQL Server says about the instance that a scan ran on.
pub(crate) fn instance_resources(sections: &crate::SectionSet) -> Option<&InstanceResourceReport> {
    let report = own_report(sections, crate::EngineReportKind::Mssql(MssqlReportKind::InstanceResources))?;
    let crate::EngineReport::Mssql(MssqlReport::InstanceResources(report)) = report else { panic!("another report") };
    Some(report)
}

/// The same for the rows of a test, as if they came from a saved capture.
pub(crate) fn instance_report<'a>(
    source: &crate::telemetry::CollectionDescription,
    rows: impl IntoIterator<Item = &'a crate::Observation>,
    complete: bool,
) -> culprit_model::Result<InstanceResourceReport> {
    let kind = crate::EngineReportKind::Mssql(MssqlReportKind::InstanceResources);
    match crate::retained_synthesis::operational_reports::explain_rows(kind, source, rows, complete)? {
        crate::EngineReport::Mssql(MssqlReport::InstanceResources(report)) => Ok(*report),
        _ => panic!("another report"),
    }
}

/// What a scan says about Query Store compilation counts and durations.
pub(crate) fn query_compilation(
    sections: &crate::SectionSet,
) -> Option<&culprit_mssql::query_store::compilation::report::CompilationReport> {
    let report = own_report(sections, crate::EngineReportKind::Mssql(MssqlReportKind::QueryCompilation))?;
    let crate::EngineReport::Mssql(MssqlReport::QueryCompilation(report)) = report else { panic!("another report") };
    Some(report)
}

/// What a scan says about requests waiting on data or allocation pages.
pub(crate) fn page_waits(
    sections: &crate::SectionSet,
) -> Option<&culprit_mssql::request_work::page_waits::report::PageWaitReport> {
    let report = own_report(sections, crate::EngineReportKind::Mssql(MssqlReportKind::PageWaits))?;
    let crate::EngineReport::Mssql(MssqlReport::PageWaits(report)) = report else { panic!("another report") };
    Some(report)
}

/// What a scan says about completed statements that spilled to tempdb.
pub(crate) fn completed_spills(
    sections: &crate::SectionSet,
) -> Option<&culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport> {
    let report = own_report(sections, crate::EngineReportKind::Mssql(MssqlReportKind::CompletedSpills))?;
    let crate::EngineReport::Mssql(MssqlReport::CompletedSpills(report)) = report else { panic!("another report") };
    Some(report)
}

/// What a scan says of the server's performance counters, and beside it of one database's.
pub(crate) fn performance_counters(
    sections: &crate::SectionSet,
) -> &[culprit_mssql::resources::performance::report::PerformanceCounterReport] {
    match own_report(sections, crate::EngineReportKind::Mssql(MssqlReportKind::PerformanceCounters)) {
        Some(crate::EngineReport::Mssql(MssqlReport::PerformanceCounters(reports))) => reports,
        _ => &[],
    }
}

/// A report that is only labels and values.
pub(crate) fn labels(report: crate::EngineReport) -> GenericSection {
    use culprit_check_kit::own_reports::OwnReport as _;

    *report.into_labels().unwrap_or_else(|report| panic!("{} has a form of its own", report.id()))
}

/// Such a section of SQL Server, from a saved read that is checked like one that a scan is about to keep.
pub(crate) fn captured_labels(
    kind: MssqlReportKind,
    read: &crate::telemetry::CapturedOperationalRead,
) -> culprit_model::Result<GenericSection> {
    let access = EngineAccess::admitted(crate::telemetry::fixture::fixture_engine(culprit_mssql::ID));
    let kind = crate::EngineReportKind::Mssql(kind);
    crate::retained_synthesis::operational_reports::explain_captured(kind, read, access).map(labels)
}

/// The same from a scan, as its report shows it. `Err` is a read that doesn't hold up.
pub(crate) fn scanned_labels(
    kind: MssqlReportKind,
    scan: &crate::SnapshotDraft,
) -> std::result::Result<Option<GenericSection>, Refused> {
    let context = ReportContext {
        server: &scan.server,
        identity: scan.identity.as_ref(),
        taken_at: &scan.taken_at,
        sources: &scan.sources,
        access: EngineAccess::admitted(crate::telemetry::fixture::fixture_engine(culprit_mssql::ID)),
    };
    let is_asked = |report: &crate::EngineReport| report.kind() == crate::EngineReportKind::Mssql(kind);
    let explained = ordered(crate::EngineReport::scanned(&culprit_mssql::ID))
        .unwrap()
        .iter()
        .map(|explain| explain(&context, scan))
        .find(|explained| explained.report.as_ref().is_some_and(is_asked));
    let Some(mut explained) = explained else { return Ok(None) };
    if let Some(refused) = explained.refused.pop() {
        return Err(refused);
    }
    Ok(explained.report.map(|report| match report.bind(scan.section_origin().unwrap()).unwrap() {
        crate::ReportSection::Generic(section) => *section,
        _ => panic!("the report has a form of its own"),
    }))
}

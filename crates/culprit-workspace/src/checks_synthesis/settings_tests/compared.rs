//! What the collector says about settings that it saved one after the other. On these engines it never put two captures
//! together, so nobody learned which setting had changed before the trouble began.
use super::super::published_reports::{Saved, in_turn, reports};
use super::*;
use crate::capture_fixtures::global_settings_findings::{GlobalSettingsFindingCase, global_settings_finding_evidence};
use crate::capture_fixtures::settings_findings::settings_finding_evidence;
use culprit_mysql_knowledge::{reads::Flavor, settings::GlobalVariableReading};
use culprit_postgres_knowledge::family::settings::SettingRow;
use culprit_protocol::derived_diagnosis::DerivedChangeEvaluation;

/// The settings that the report calls changed. `None` if it couldn't compare two captures.
fn changed(report: &DerivedDiagnosis) -> Option<Vec<&str>> {
    let compared = report.description.change_evaluations.iter();
    let compared = compared.filter(|row| matches!(row, DerivedChangeEvaluation::Settings { .. })).count();
    let mut names: Vec<_> = report
        .changes
        .iter()
        .map(|row| {
            assert_eq!(row.inputs.len(), 2, "the row before and the row after");
            row.change.object.as_deref().unwrap()
        })
        .collect();
    names.sort_unstable();
    assert!(compared == 1 || names.is_empty());
    (compared == 1).then_some(names)
}

fn process(source: &mut CollectionDescription) -> &mut SourcePartition {
    let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }), .. } =
        &mut source.observation
    else {
        panic!()
    };
    &mut execution.partition
}

/// The same server in its next process.
fn restarted((mut source, rows): Saved) -> Saved {
    let SourcePartition::InstanceLocal { epoch, .. } = process(&mut source) else { panic!() };
    *epoch = Some(digest(b"the process after a restart"));
    (source, rows)
}

/// A server that took over the address.
fn of_another_server((mut source, rows): Saved) -> Saved {
    let SourcePartition::InstanceLocal { member: Some(member), .. } = process(&mut source) else { panic!() };
    member.native = NativeIdentity::new("another-member");
    (source, rows)
}

/// Rows of `pg_settings`: the name, the value, where the server says it comes from, and who may change it.
type Row = (&'static str, Option<&'static str>, Option<&'static str>, &'static str);

/// `with` replaces rows of the same name.
fn rows(node: Option<&str>, rows: &[Row], with: &[Row]) -> Vec<TelemetryRecord> {
    let row = |of: &Row| {
        let (name, setting, source, context) = *with.iter().find(|other| other.0 == of.0).unwrap_or(of);
        let row = SettingRow {
            name: name.into(),
            setting: setting.map(Into::into),
            unit: None,
            boot_value: None,
            source: source.map(Into::into),
            context: context.into(),
            pending_restart: false,
        };
        TelemetryRecord::Setting(row.into_observation(node).unwrap())
    };
    rows.iter().map(row).collect()
}

fn postgresql(with: &[Row]) -> Saved {
    let rows = rows(
        None,
        &[
            ("autovacuum", Some("on"), Some("default"), "sighup"),
            ("max_connections", Some("200"), Some("configuration file"), "postmaster"),
            ("work_mem", Some("16384"), Some("configuration file"), "user"),
            ("maintenance_work_mem", Some("262144"), Some("user"), "user"),
            ("statement_timeout", Some("0"), None, "user"),
            ("application_name", None, Some("client"), "user"),
        ],
        with,
    );
    let (mut source, _) = settings_finding_evidence(Case::Enabled);
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.records = rows.len() as u32;
    snapshot.sources = vec![StateSourceCoverage::collected("pg_settings".into(), rows.len() as u32)];
    (source, rows)
}

/// A session may choose most settings for itself, so nearly every real capture has rows that say nothing about the server.
/// They used to stop the comparison of all others.
#[tokio::test]
async fn postgresql_names_the_settings_that_somebody_configured_and_nothing_else() {
    let captures = [
        postgresql(&[]),
        postgresql(&[]),
        // Another login, and another limit of the collector's own session.
        postgresql(&[
            ("maintenance_work_mem", Some("1024"), Some("user"), "user"),
            ("statement_timeout", Some("5000"), None, "user"),
        ]),
        postgresql(&[("work_mem", Some("65536"), Some("configuration file"), "user")]),
        // A new number of connections only counts after a restart.
        restarted(postgresql(&[
            ("work_mem", Some("65536"), Some("configuration file"), "user"),
            ("max_connections", Some("400"), Some("configuration file"), "postmaster"),
        ])),
    ];
    let reports = reports(in_turn(captures)).await;
    let changes: Vec<_> = reports.iter().map(changed).collect();
    let expected = [None, Some(vec![]), Some(vec![]), Some(vec!["work_mem"]), Some(vec!["max_connections"])];
    assert_eq!(changes, expected);
    for report in &reports {
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }
}

#[tokio::test]
async fn postgresql_never_calls_the_settings_of_another_server_a_change() {
    let other = [("work_mem", Some("65536"), Some("configuration file"), "user")];
    let reports = reports(in_turn([postgresql(&[]), of_another_server(postgresql(&other))])).await;
    assert_eq!(changed(&reports[1]), None);
    assert!(reports[1].description.context_issues.contains(&DerivedContextIssue::UnqualifiedCatalogScope));
}

#[tokio::test]
async fn mysql_and_mariadb_name_a_changed_setting_also_after_a_restart() {
    for flavor in [Flavor::Mysql, Flavor::Mariadb] {
        let usual = || global_settings_finding_evidence(flavor, GlobalSettingsFindingCase::Enabled);
        let (source, mut rows) = usual();
        let slower = GlobalVariableReading::new(flavor, "long_query_time", Some("10".into())).unwrap();
        rows[2] = TelemetryRecord::Setting(slower.into_observation().unwrap());
        let reports = reports(in_turn([usual(), usual(), restarted((source, rows))])).await;
        let changes: Vec<_> = reports.iter().map(changed).collect();
        assert_eq!(changes, [None, Some(vec![]), Some(vec!["long_query_time"])], "{flavor:?}");
        for report in &reports[..2] {
            assert!(report.findings.is_empty(), "{flavor:?}: {:?}", report.findings);
        }
    }
}

/// Each node has its own configuration, and behind one address the next capture can be from another one.
#[tokio::test]
async fn yugabytedb_names_a_changed_setting_of_one_node() {
    let node = |node: &str, with: &[Row]| -> Saved {
        let usual = [
            ("max_connections", Some("300"), Some("configuration file"), "postmaster"),
            ("yb_enable_optimizer_statistics", Some("off"), Some("default"), "user"),
            ("statement_timeout", Some("0"), None, "user"),
        ];
        let rows = rows(Some(node), &usual, with);
        let count = rows.len() as u32;
        let database = DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::YUGABYTE,
            "shop",
            "yb.example.invalid",
            5433,
            None,
        );
        let source = CollectionDescription {
            target: database.into(),
            partition: SourcePartition::Target,
            source: format!("ysql-pg_settings-{node}"),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Settings,
                observed_from: "2020-01-01T10:00:00Z".into(),
                observed_until: "2020-01-01T10:00:01Z".into(),
                records: count,
                sources: vec![StateSourceCoverage::collected("pg_settings".into(), count)],
            }),
        };
        (source, rows)
    };
    let on = [("yb_enable_optimizer_statistics", Some("on"), Some("configuration file"), "user")];
    let own = [("statement_timeout", Some("5000"), None, "user")];
    let captures = [node("yb-1", &[]), node("yb-1", &own), node("yb-1", &on), node("yb-2", &[])];
    let reports = reports(in_turn(captures)).await;
    let changes: Vec<_> = reports.iter().map(changed).collect();
    assert_eq!(changes, [None, Some(vec![]), Some(vec!["yb_enable_optimizer_statistics"]), None]);
}

/// Outside Azure, a database has no number in its captures. The server names itself, its process and the recovery fork.
#[tokio::test]
async fn sql_server_outside_azure_names_a_changed_setting() {
    let usual = || mssql_settings(NativeSettingsFormat::MssqlSettings, "16");
    let (source, mut rows) = usual();
    let TelemetryRecord::Setting(threshold) = &mut rows[2] else { panic!() };
    (threshold.value, threshold.value_in_use) = (Some("50".into()), Some("50".into()));
    let reports = reports(in_turn([usual(), usual(), (source, rows)])).await;
    let changes: Vec<_> = reports.iter().map(changed).collect();
    assert_eq!(changes, [None, Some(vec![]), Some(vec!["cost threshold for parallelism"])]);
}

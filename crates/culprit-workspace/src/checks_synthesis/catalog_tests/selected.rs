//! The collector saves tables, indexes and keys one by one and chooses which of them an analysis reads together. Four
//! engines give a database no incarnation, and on them it chose nothing. Tests that handed the captures over never saw it.
use super::super::published_reports::{Saved, in_turn, reports};
use super::postgres::Relation;
use super::*;
use crate::capture_fixtures::mssql_schema_catalogs::{MssqlSchemaCatalogCase, mssql_schema_catalog_evidence};
use culprit_core::DerivedDiagnosis;

/// The subjects that this check reports, and from how many captures it knows each of them.
fn found<'a>(report: &'a DerivedDiagnosis, check: &str) -> Vec<(&'a str, usize)> {
    let of_check = report.findings.iter().filter(|row| row.finding.check == check);
    of_check
        .map(|row| {
            let captures = row.inputs.iter().map(|input| &input.capture.observation_id);
            let captures: std::collections::BTreeSet<_> = captures.collect();
            (row.finding.subject.name.as_str(), captures.len())
        })
        .collect()
}

fn counted(source: &mut CollectionDescription, rows: usize) {
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.records = rows as u32;
    snapshot.sources = vec![StateSourceCoverage::collected(snapshot.sources[0].source.clone(), rows as u32)];
}

const USERS: Relation = Relation { database: "16384", oid: "50000", name: "users" };
const TEAMS: Relation = Relation { oid: "50100", name: "teams", ..USERS };

/// The captures of tables, columns, foreign keys and indexes, in this order. Each table has the same index twice.
fn postgres_database(tables: &[Relation]) -> [Saved; 4] {
    let saved = |dataset, source, rows: Vec<TelemetryRecord>| {
        let mut header = postgres::snapshot(dataset, source, rows.len() as u32);
        header.target = DatabaseIdentity::server(engine_ids::POSTGRES, "shop", "pg.internal", 5432, None).into();
        (header, rows)
    };
    let twice = |table: &Relation| {
        ["1", "2"].map(|nth| {
            let (oid, name) = (format!("{}{nth}", table.oid), format!("{}_email_{nth}", table.name));
            postgres::index_of(*table, &oid, &name, "1", "3126", Some(""), None)
        })
    };
    let columns = tables.iter().map(|table| postgres::column_of(*table, "email", "1")).collect();
    [
        saved(SnapshotDataset::Tables, "pg_stat_user_tables", tables.iter().copied().map(postgres::table_of).collect()),
        saved(SnapshotDataset::Columns, postgres::COLUMNS.source(), columns),
        saved(SnapshotDataset::ForeignKeys, "pg_constraint", vec![]),
        saved(SnapshotDataset::Indexes, "pg_stat_user_indexes", tables.iter().flat_map(twice).collect()),
    ]
}

const DUPLICATE: &str = "duplicate-index";

/// The checks see the tables beside the indexes for the first time. On a schema without a problem they stay silent, however
/// often it is saved.
#[tokio::test]
async fn a_healthy_schema_publishes_nothing_on_any_engine() {
    let postgresql = || {
        let [tables, columns, keys, (mut source, mut rows)] = postgres_database(&[USERS, TEAMS]);
        // The second of each pair is the same index once more.
        rows = rows.into_iter().step_by(2).collect();
        counted(&mut source, rows.len());
        [tables, columns, keys, (source, rows)]
    };
    let mysql = || {
        let [tables, columns, keys, (mut source, mut rows)] = mysql::audit_events();
        // The wider index covers the first one.
        rows.remove(0);
        counted(&mut source, rows.len());
        [tables, columns, keys, (source, rows)]
    };
    for (engine, twice) in [
        ("PostgreSQL", [postgresql(), postgresql()].concat()),
        ("MySQL", [mysql(), mysql()].concat()),
        ("YugabyteDB", vec![yugabyte::table("16384"); 2]),
    ] {
        let saved = twice.len();
        let reports = reports(in_turn(twice)).await;
        assert_eq!(reports.len(), saved, "{engine}");
        for (at, report) in reports.iter().enumerate() {
            let ids: Vec<_> = report.findings.iter().map(|row| row.finding.id.as_str()).collect();
            assert!(ids.is_empty(), "{engine}, report {at}: {ids:?}");
            assert!(report.changes.is_empty(), "{engine}, report {at}: {:?}", report.changes);
        }
        let read = reports.last().unwrap().description.inputs.len();
        assert!(read > 1, "{engine}: it was judged with what was saved before it");
    }
}

#[tokio::test]
async fn postgresql_reports_an_index_with_the_tables_that_were_saved_before_it() {
    let reports = reports(in_turn(postgres_database(&[USERS]))).await;
    let [tables, .., indexes] = reports.as_slice() else { panic!("{} reports", reports.len()) };
    assert_eq!(tables.description.inputs.len(), 1, "nothing was saved before it");
    assert_eq!(indexes.description.inputs.len(), 4);
    assert!(indexes.description.context_issues.is_empty(), "{:?}", indexes.description.context_issues);
    assert_eq!(found(indexes, DUPLICATE), [("public.users.users_email_2", 2)]);
}

/// No check judges a part of a catalog. Each one that got nothing for that reason says which read was cut, where, and how
/// many rows there are.
#[tokio::test]
async fn each_check_without_its_catalog_names_the_read_its_limit_and_how_many_rows_there_are() {
    let cut = |(mut source, rows): Saved| {
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        let first = SourcePart::FirstRows { of: Some(50_000) };
        snapshot.sources[0] = snapshot.sources[0].clone().with_part(Some(first));
        (source, rows)
    };
    let [tables, columns, keys, indexes] = postgres_database(&[USERS]);
    let of_indexes = [tables.clone(), columns.clone(), keys.clone(), cut(indexes.clone())];
    let of_tables = [cut(tables), columns, keys, indexes];
    for (captures, why, checks) in [
        (
            of_indexes,
            "Only the first 2 of the 50,000 rows of pg_stat_user_indexes were read. One read takes no more.",
            &[DUPLICATE, "unused-index", "overlapping-index"][..],
        ),
        (
            of_tables,
            "Only the first 1 of the 50,000 rows of pg_stat_user_tables were read. One read takes no more.",
            &["over-indexed"][..],
        ),
    ] {
        let reports = reports(in_turn(captures)).await;
        let report = &reports[3];
        let told = &report.description.finding_evaluations.checks;
        let told: Vec<_> =
            told.iter().map(|check| (check.check.as_str(), check.status, check.reason.as_deref())).collect();
        for check in checks {
            assert!(found(report, check).is_empty(), "{check}");
            let Some((_, status, Some(said))) = told.iter().find(|(name, ..)| name == check) else {
                panic!("{check}: {told:#?}")
            };
            assert_eq!(*status, culprit_model::CheckStatus::Unavailable, "{told:#?}");
            assert!(said.ends_with(why), "{check}: {said}");
        }
        assert!(report.description.context_issues.contains(&DerivedContextIssue::PartialCatalog));
    }
}

/// The new database has the same name and the same table. Its indexes are never judged by the old table.
#[tokio::test]
async fn postgresql_never_compares_a_database_with_the_one_that_had_its_name_before() {
    let created_again = postgres_database(&[Relation { database: "16412", ..USERS }]);
    let [old_tables, old_columns, old_keys, _] = postgres_database(&[USERS]);
    let [tables, columns, keys, indexes] = created_again;
    let captures = [old_tables, old_columns, old_keys, indexes.clone(), tables, columns, keys, indexes];
    let reports = reports(in_turn(captures)).await;
    let (first, last) = (&reports[3], &reports[7]);
    assert!(found(first, DUPLICATE).is_empty(), "{:?}", first.findings);
    let issues = &first.description.context_issues;
    assert!(issues.contains(&DerivedContextIssue::ChangedCatalogSubject), "{issues:?}");
    assert_eq!(found(last, DUPLICATE).len(), 1, "once the new database was saved as a whole");
}

/// One table was created after the others were saved, again or for the first time. Nobody can tell which columns its indexes
/// have. The other tables are still judged.
#[tokio::test]
async fn postgresql_leaves_out_only_the_table_that_was_created_in_between() {
    let again = [Relation { oid: "50007", ..USERS }, TEAMS];
    let new = [USERS, TEAMS, Relation { oid: "50200", name: "invoices", ..USERS }];
    let teams = ("public.teams.teams_email_2", 2);
    let users = ("public.users.users_email_2", 2);
    for (later, expected) in [(&again[..], vec![teams]), (&new, vec![teams, users])] {
        let [tables, columns, keys, _] = postgres_database(&[USERS, TEAMS]);
        let [.., indexes] = postgres_database(later);
        let reports = reports(in_turn([tables, columns, keys, indexes])).await;
        let mut subjects = found(&reports[3], DUPLICATE);
        subjects.sort_unstable();
        assert_eq!(subjects, expected);
        let issues = &reports[3].description.context_issues;
        assert_eq!(*issues, [DerivedContextIssue::ChangedCatalogSubject]);
    }
}

#[tokio::test]
async fn mysql_reports_an_index_with_the_tables_that_were_saved_before_it() {
    let of_one_server = reports(in_turn(mysql::audit_events())).await;
    assert_eq!(of_one_server[3].description.inputs.len(), 4);
    assert_eq!(found(&of_one_server[3], DUPLICATE), [("shop.audit_events.ix_customer", 2)]);

    let [tables, columns, keys, indexes] = mysql::audit_events();
    let elsewhere = |(mut source, rows): Saved| {
        source.target = DatabaseIdentity::server(engine_ids::MYSQL, "shop", "mysql-2.internal", 3306, None).into();
        (source, rows)
    };
    let of_two_servers = reports(in_turn([tables, columns, keys, elsewhere(indexes)])).await;
    assert_eq!(of_two_servers[3].description.inputs.len(), 1);
    assert!(found(&of_two_servers[3], DUPLICATE).is_empty());
}

#[tokio::test]
async fn yugabytedb_reports_a_constraint_with_the_table_of_the_same_database_only() {
    for (database, captures) in [("16384", 2), ("16412", 1)] {
        // Foreign keys are read for themselves, and until then nobody knows all constraints.
        let foreign_keys = (yugabyte::snapshot(SnapshotDataset::ForeignKeys, "pg_constraint", 0), vec![]);
        let saved = [yugabyte::table("16384"), foreign_keys, yugabyte::check_constraint(database)];
        let reports = reports(in_turn(saved)).await;
        assert_eq!(found(&reports[2], "untrusted-constraint"), [("public.orders", captures)], "{database}");
    }
}

/// Outside Azure, the server says which files and which recovery fork a capture is about.
#[tokio::test]
async fn sql_server_outside_azure_reports_a_constraint_with_the_table_of_the_same_database_files_only() {
    let original = local_owner::primary(true).await;
    let primary = original.verified_original().unwrap();
    for (same_files, captures) in [(true, 2), (false, 1)] {
        let (local, mut rows) = local_owner::local_table(&primary);
        let mut saved = vec![(local.clone(), std::mem::take(&mut rows))];
        if !same_files {
            let SourcePartition::InstanceLocal { epoch, .. } = &mut saved[0].0.partition else { panic!() };
            *epoch = Some(culprit_model::plan::digest(b"the files of the database before it was restored"));
        }
        let constraints =
            mssql_schema_catalog_evidence(MssqlSchemaCatalogCase::Exact).into_iter().find(|(source, _)| {
                source
                    .observation
                    .snapshot()
                    .is_some_and(|snapshot| snapshot.dataset == SnapshotDataset::CheckConstraints)
            });
        let (mut source, rows) = constraints.unwrap();
        (source.target, source.partition) = (local.target, local.partition);
        let SourceObservation::Snapshot { header, .. } = &mut source.observation else { panic!() };
        *header = Some(SnapshotCaptureHeader::LocalResource { database_writable: true, shared_with: None });
        saved.push((source, rows));
        let reports = reports(in_turn(saved)).await;
        let subjects = found(&reports[1], "untrusted-constraint");
        let [(_, read)] = subjects[..] else { panic!("{subjects:?}") };
        assert_eq!(read, captures, "same_files={same_files}");
    }
}

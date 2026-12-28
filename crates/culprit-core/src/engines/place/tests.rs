pub(crate) mod shop;

use super::{Place, engine_of};
use crate::{
    Observation, QueryCosts,
    analysis::{
        checks::{
            own::{engine_advice_covers_workload, engine_beside, engine_pinning_note},
            test_context,
        },
        postgres_settings_fixture::set_multixacts,
        waits::snapshot_with,
    },
    facts::mssql::plan_capture::parse_native_statement,
};
use culprit_check_kit::{SharedCheck, settings::CONFIGURATION};
use culprit_model::{Counter, MeasurementScope, SourceOutcome, SourceState};
use culprit_portable_roster::engine_ids::{MSSQL, SQLITE, YUGABYTE};
use culprit_postgres_knowledge::maintenance::FreezeAge;
use culprit_sqlite_knowledge::{evidence::SqliteFact, file::SqliteFileHealth};
use culprit_yugabyte_knowledge::{catalog_scan::DocdbIndex, statement_metrics::DocdbStatementMetrics};

#[test]
fn what_an_engine_adds_to_a_shared_check_runs_under_that_check_s_name() {
    let snapshot = snapshot_with(YUGABYTE);
    test_context(&snapshot, |context| {
        let adds = |check| engine_beside(&shop::place(), check, &CONFIGURATION, context).map(|found| found.len());
        assert_eq!(adds(SharedCheck::Config).unwrap(), 1, "The second entry has nothing for this scan");
        assert_eq!(adds(SharedCheck::StaleStatistics).unwrap(), 0, "The shop adds nothing to this check");
        assert!(adds(SharedCheck::Deadlocks).is_err(), "The entry answers under the name of another check");
    });
}

#[test]
fn a_check_reads_what_its_engine_measured_about_this_one_statement() {
    let shop = shop::place();
    let mut snapshot = snapshot_with(YUGABYTE);
    let measured = DocdbStatementMetrics { retries: Some(Counter::new(7)), ..Default::default() };
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries.truncate(2);
    assert_eq!(queries.len(), 2);
    queries[0].costs = Some(QueryCosts::default());
    queries[1].costs = Some(QueryCosts { native: Some(measured.clone().into()), ..Default::default() });
    assert_eq!(shop.measured(&snapshot, 0), None, "This statement has only figures that every engine has");
    assert_eq!(shop.measured(&snapshot, 1), Some(&measured));
    assert_eq!(shop.measured(&snapshot, 2), None, "The scan has no third statement");
    let stranger = Place { measured: |_| None, ..shop };
    assert_eq!(stranger.measured(&snapshot, 1), None, "Another engine's figures aren't its own");
}

#[test]
fn a_check_reads_what_its_engine_keeps_on_this_one_index() {
    let shop = shop::place();
    let mut snapshot = snapshot_with(YUGABYTE);
    let kept = DocdbIndex { hash_columns: vec!["id".into()], tablets: Some(3) };
    snapshot.indexes.truncate(2);
    assert_eq!(snapshot.indexes.len(), 2);
    snapshot.indexes[0].native = None;
    snapshot.indexes[1].native = Some(kept.clone().into());
    assert_eq!(shop.on_index(&snapshot, 0), None, "The engine keeps nothing on this index");
    assert_eq!(shop.on_index(&snapshot, 1), Some(&kept));
    assert_eq!(shop.on_index(&snapshot, 2), None, "The scan has no third index");
    let stranger = Place { on_index: |_| None, ..shop };
    assert_eq!(stranger.on_index(&snapshot, 1), None, "Another engine's figures aren't its own");
}

#[test]
fn only_the_engine_that_wrote_a_plan_reads_the_notes_in_it() {
    let used = r#"<StatisticsInfo Statistics="[st_products]" Table="[products]" Schema="[shop]" Database="[demo]" />"#;
    let xml = format!(
        r#"<ShowPlanXML><StmtSimple QueryHash="0x01" StatementText="SELECT 1"><QueryPlan>
        <OptimizerStatsUsage>{used}</OptimizerStatsUsage>
        <RelOp NodeId="1" PhysicalOp="Constant Scan" LogicalOp="Constant Scan" EstimateRows="1" />
        </QueryPlan></StmtSimple></ShowPlanXML>"#
    );
    let plan = parse_native_statement(&xml, Some("0x01")).unwrap();
    let used_by = |engine| engine_of(&engine).unwrap().compiled_statistics(&plan).len();
    assert_eq!(used_by(MSSQL), 1);
    assert_eq!(used_by(YUGABYTE), 0);
}

#[test]
fn a_fact_about_another_database_never_reaches_a_check() {
    let shop = shop::place();
    let mut snapshot = snapshot_with(YUGABYTE);
    let age = FreezeAge { subject: "orders".into(), age: 1.0, freeze_max_age: None };
    set_multixacts(&mut snapshot, vec![age]);
    snapshot.server.database = "shop".into();
    assert_eq!(shop.facts(&snapshot).observed.len(), 1);
    snapshot.server.database = "warehouse".into();
    assert_eq!(shop.facts(&snapshot).observed.len(), 0);
}

#[test]
fn a_fact_outside_the_row_of_its_own_read_never_reaches_a_check() {
    let shop = shop::place();
    let mut snapshot = snapshot_with(SQLITE);
    snapshot.server.database = "shop".into();
    snapshot.observations.clear();
    let health = SqliteFact::FileHealth(Box::new(SqliteFileHealth { wal_bytes: Some(256.0), before: None }));
    snapshot.set_own_fact(health.into()).unwrap();
    assert_eq!(shop.facts(&snapshot).observed.len(), 1);
    let source = snapshot.observations[0].source.clone();
    let source = culprit_model::SourceId::parse(source.as_str()).unwrap();
    let gap = SourceOutcome { source, state: SourceState::Partial, reason: None };
    let spoil: [&dyn Fn(&mut Observation); 4] = [
        &|row| row.source = "another-read".into(),
        &|row| row.scope = MeasurementScope::Server,
        &|row| row.key = "one-of-many".into(),
        &|row| row.coverage = Some(gap.clone()),
    ];
    for (which, spoil) in spoil.iter().enumerate() {
        let mut spoiled = snapshot.clone();
        spoil(&mut spoiled.observations[0]);
        assert_eq!(shop.facts(&spoiled).observed.len(), 0, "change {which}");
    }
}

#[test]
fn an_engine_s_own_advice_is_asked_only_with_the_facts_about_the_scanned_database() {
    let shop = shop::place();
    let mut snapshot = snapshot_with(YUGABYTE);
    let age = FreezeAge { subject: "orders".into(), age: 1.0, freeze_max_age: None };
    set_multixacts(&mut snapshot, vec![age]);
    for (database, is_the_shop) in [("shop", true), ("office", false)] {
        snapshot.server.database = database.into();
        assert_eq!(engine_pinning_note(&shop, &snapshot).is_some(), is_the_shop, "{database}");
        assert_eq!(engine_advice_covers_workload(&shop, &snapshot), is_the_shop, "{database}");
    }
    snapshot.server.database = "shop".into();
    snapshot.workload = None;
    assert!(!engine_advice_covers_workload(&shop, &snapshot), "nothing was measured that it could be about");
}

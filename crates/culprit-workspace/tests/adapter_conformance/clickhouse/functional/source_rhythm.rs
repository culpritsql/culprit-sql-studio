//! The SQL half of the shared cases about late sources, the state of a database and the alarm.
use super::*;
use crate::{
    adapter_conformance::source_rhythm::{
        COMPLETE, CUT_SHORT, NO_COUNTS, PublishedRead, assert_alarms, assert_states, assert_statuses, published,
        written_counts,
    },
    capture_fixtures::{derived_diagnoses::labeled_diagnosis, interval_reads::cases},
};
use culprit_evidence::analytical::query_helpers::{QueryHelperAssets, QueryHelperBinding, QueryHelperPolicy};
use culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription;

/// One published analysis that cases copy, and the views that are asked about the copies.
pub(super) struct Installed {
    /// The range of the analysis.
    pub(super) template: String,
    pub(super) contract: culprit_evidence::delivery::contract::Contract,
    pub(super) database: culprit_protocol::CollectionTarget,
    pub(super) description: DerivedDiagnosisDescription,
    pub(super) assets: QueryHelperAssets,
}
pub(super) async fn installed(server: &Server) -> Installed {
    server.deploy();
    let catalog = SchemaCatalog::new().unwrap();
    let read = cases().remove(0).reads.remove(0);
    let (source, output) = labeled_diagnosis(read.source.target.clone(), "One analysis that the cases copy");
    let description = output.description.clone();
    let policy = QueryHelperPolicy {
        name: "Pilot".into(),
        analyzer: description.analyzer.clone(),
        rules_version: description.rules_version.clone(),
        history_from: "2019-01-01T00:00:00Z".into(),
        regression_checks: culprit_core::analysis::regression_checks(),
    };
    let records = output.into_records().collect();
    let recovery = Recovery::capture_as(server.client.destination(), catalog.digest(), source, records, read.capture);
    let scenario = Scenario::new(server, recovery).await;
    scenario.complete().await;
    let manifest = scenario.range.manifest();
    let binding = QueryHelperBinding::new(policy, &manifest.contract, scenario.range.store_id()).unwrap();
    let assets = culprit_store_clickhouse::query_assets::configured(binding).unwrap();
    for command in &assets.commands {
        server.execute(command);
    }
    let (contract, database) = (manifest.contract.clone(), manifest.source.target.clone());
    Installed { template: manifest.range_id.clone(), contract, database, description, assets }
}

/// The copies of one published analysis, with the times and the keys of the reads.
fn insert(server: &Server, template: &str, counts: &str, reads: &[PublishedRead]) {
    let rows = reads.iter().map(|read| {
        let (judged, whole) = read.judges.as_ref().map_or(("", true), |(judged, whole)| (judged.as_str(), *whole));
        format!(
            "('{}','{}','{}','{}','{}',{},'{judged}',{whole})",
            read.range_id, read.resource_id, read.source_id, read.logical_source_id, read.source_name, read.seconds_ago
        )
    });
    let rows = rows.collect::<Vec<_>>().join(",");
    let header = format!("replaceAll(P.SourceDescription,'{counts}','{NO_COUNTS}')");
    server.send(
        &format!(
            "INSERT INTO CulpritPublishedRangesV1 WITH now64(9)-toIntervalSecond(R.6) AS At SELECT P.* REPLACE(R.1 AS RangeId,R.1 AS PublicationId,R.2 AS ResourceId,R.3 AS SourceId,R.4 AS LogicalSourceId,R.5 AS SourceName,At AS CollectedFrom,At AS CollectedUntil,if(R.8,{header},replaceAll({header},'{COMPLETE}','{CUT_SHORT}')) AS SourceDescription,nullIf(R.7,'') AS JudgedSourceId,if(R.7='',NULL,At) AS JudgedReadUntil) FROM CulpritPublishedRangesV1 AS P CROSS JOIN (SELECT arrayJoin([{rows}]) AS R) AS N WHERE P.RangeId='{template}'"
        ),
        &[],
        60,
    );
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse container from dev/smoke-clickhouse.py"]
async fn only_a_source_that_is_late_by_its_own_rhythm_raises_the_alarm() {
    let server = Server::new();
    let Installed { template, description, assets, .. } = installed(&server).await;
    let counts = written_counts(&description);
    let published = published();
    for reads in published.chunks(200) {
        insert(&server, &template, &counts, reads);
    }
    let row = |row: Vec<Value>| row.into_iter().map(|cell| cell.as_str().unwrap().to_owned()).collect::<Vec<_>>();
    let strings = async |query: String, names: &[&str]| {
        let columns = names.iter().map(|name| (*name, "String")).collect::<Vec<_>>();
        server.values(query, BTreeMap::new(), &columns).await.into_iter().map(row).collect::<Vec<_>>()
    };
    let three = |rows: Vec<Vec<String>>| rows.into_iter().map(|row| <[String; 3]>::try_from(row).unwrap());

    let states = "SELECT ResourceId,LogicalSourceId,State FROM PilotSourceStates(asof=now64(9),max_age_seconds=1800)";
    let states = strings(states.into(), &["ResourceId", "LogicalSourceId", "State"]).await;
    assert_states(&three(states).collect::<Vec<_>>());

    let statuses = "SELECT ResourceId,State,arrayStringConcat(LateSources,',') AS Late,arrayStringConcat(UnjudgedSources,',') AS Unjudged FROM PilotStatusRows(asof=now64(9),max_age_seconds=1800)";
    let names = |names: &str| names.split(',').filter(|name| !name.is_empty()).map(Into::into).collect::<Vec<_>>();
    let statuses = strings(statuses.into(), &["ResourceId", "State", "Late", "Unjudged"]).await;
    let statuses = statuses.iter().map(|row| (row[0].clone(), row[1].clone(), names(&row[2]), names(&row[3])));
    assert_statuses(&statuses.collect::<Vec<_>>());

    let rule = &assets.operator.alerts["groups"][1]["rules"][0]["data"][0]["model"]["rawSql"];
    let (alarm, settings) = rule.as_str().unwrap().rsplit_once(" SETTINGS ").unwrap();
    let raised = format!("SELECT ResourceId,LogicalSourceId,Kind FROM ({alarm}) WHERE Value>0 SETTINGS {settings}");
    let raised = server.asked_by_grafana(&raised).into_iter().map(row).collect();
    assert_alarms(&three(raised).collect::<Vec<_>>());

    // Two versions of a read that contradict each other prove nothing, so the one before it is the newest.
    let newest = published.iter().position(|read| read.source_name == "catalog").unwrap();
    let (newest, before) = (&published[newest], &published[newest + 1]);
    server.execute(&format!(
        "INSERT INTO CulpritPublishedRangesV1 SELECT P.* REPLACE(lower(hex(SHA256(P.PublicationId))) AS PublicationId) FROM CulpritPublishedRangesV1 AS P WHERE P.RangeId='{}'",
        newest.range_id
    ));
    let hours = format!(
        "SELECT toString(dateDiff('hour',LastReadAt,now64(9))) AS Hours FROM PilotSources(asof=now64(9)) WHERE LogicalSourceId='{}'",
        newest.logical_source_id
    );
    assert_eq!(strings(hours, &["Hours"]).await, [[(before.seconds_ago / 3600).to_string()]]);
}

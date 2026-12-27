//! The SQL half of the shared cases about copies that contradict each other.
use super::{
    source_rhythm::{Installed, installed},
    *,
};
use crate::adapter_conformance::contradictions::{TABLES, Written, assert_withheld, written};
use culprit_evidence::analytical::{
    projection::ScalarType,
    schema::{OutputColumn, control::PUBLICATIONS},
};
use culprit_store_clickhouse::schema::Schema;

/// Another value of the column's own type.
fn other(column: &OutputColumn) -> String {
    let value = format!("assumeNotNull({})", column.name);
    let other = match column.kind {
        ScalarType::String | ScalarType::JsonContainer => format!("concat({value},'x')"),
        ScalarType::Bool => format!("NOT {value}"),
        ScalarType::Long | ScalarType::ExactCounter | ScalarType::Real => format!("{value}+1"),
        ScalarType::Timestamp => format!("{value}-INTERVAL 1 MILLISECOND"),
    };
    format!("CAST({other},'{}') AS {}", Schema::column_type(column).replace('\'', "\\'"), column.name)
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse container from dev/smoke-clickhouse.py"]
async fn two_copies_that_differ_in_any_column_show_neither() {
    let server = Server::new();
    let Installed { template, description, .. } = installed(&server).await;
    let catalog = SchemaCatalog::new().unwrap();
    for (table, view) in TABLES {
        let written = written(table, catalog.tables().find(|schema| schema.table() == table).unwrap().columns());
        let ranges = written.iter().map(|range| format!("'{}'", range.range_id)).collect::<Vec<_>>().join(",");
        let copy = |table: &str, own: &str| {
            server.execute(&format!(
                "INSERT INTO {table} SELECT P.* REPLACE({own}N.RangeId AS RangeId) FROM (SELECT * FROM {table} WHERE RangeId='{template}') AS P CROSS JOIN (SELECT arrayJoin([{ranges}]) AS RangeId) AS N"
            ));
        };
        copy(PUBLICATIONS, "N.RangeId AS LogicalSourceId,now64(9)-INTERVAL 1 MINUTE AS CollectedUntil,");
        if table != PUBLICATIONS {
            copy(table, "");
        }
        for some in written.chunks(20) {
            let again = some.iter().map(|Written { range_id, changed }| {
                let replaced = changed.map(|column| format!(" REPLACE({})", other(column))).unwrap_or_default();
                format!("SELECT *{replaced} FROM {table} WHERE RangeId='{range_id}'")
            });
            server.execute(&format!("INSERT INTO {table} {}", again.collect::<Vec<_>>().join(" UNION ALL ")));
        }
        let shown = async |view: &str, column: &str| {
            // The incidents are asked for by their episodes. Here that is every one.
            let episodes = match view {
                "EpisodeRows" => "episodes=(SELECT groupUniqArray(cityHash64(EpisodeId)) FROM CulpritIncidentsV1),",
                _ => "",
            };
            let query = format!("SELECT DISTINCT {column} FROM Pilot{view}({episodes}asof=now64(9))");
            let rows = server.values(query, BTreeMap::new(), &[(column, "String")]).await;
            rows.iter().map(|row| row[0].as_str().unwrap().to_owned()).collect::<Vec<_>>()
        };
        if table == PUBLICATIONS {
            // Two views read this table in ClickHouse: one for the analyses, and one for the sources.
            assert_withheld("AnalysisReads", &written, &shown("AnalysisReads", "RangeId").await);
            assert_withheld("Sources", &written, &shown("Sources", "LogicalSourceId").await);
            assert_eq!(shown("Names", "ConnectionAlias").await, [description.display.connection_alias.as_str()]);
        } else {
            assert_withheld(view, &written, &shown(view, "RangeId").await);
        }
    }
}

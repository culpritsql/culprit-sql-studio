//! The KQL half of the shared cases about copies that contradict each other.
use super::{arrivals::Copies, *};
use crate::adapter_conformance::contradictions::{TABLES, Written, assert_withheld, written};
use culprit_evidence::analytical::{
    projection::ScalarType,
    schema::{OutputColumn, control::PUBLICATIONS},
};
use culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription;

/// Another value of the column's own type.
fn other(column: &OutputColumn) -> String {
    let name = &column.name;
    let other = match column.kind {
        ScalarType::String => format!("strcat({name},\"x\")"),
        // This union is written to the physical table. JSON becomes dynamic only when the views read it.
        ScalarType::JsonContainer => r#"tostring(dynamic({"another":"value"}))"#.into(),
        ScalarType::Bool => format!("not(coalesce({name},false))"),
        ScalarType::Long => format!("coalesce({name},long(0))+1"),
        ScalarType::ExactCounter => format!("coalesce({name},decimal(0))+decimal(1)"),
        ScalarType::Real => format!("coalesce({name},real(0))+1.0"),
        ScalarType::Timestamp => format!("coalesce({name},datetime(2020-01-01))-1ms"),
    };
    format!("{name}={other}")
}

pub(super) async fn assert_neither_is_shown(
    emulator: &Emulator,
    template: &CommittedRange,
    description: &DerivedDiagnosisDescription,
) {
    let name = "Contradictions";
    let copies = Copies::new(emulator, name, template, description);
    let catalog = SchemaCatalog::new().unwrap();
    for (table, view) in TABLES {
        let columns = catalog.tables().find(|schema| schema.table() == table).unwrap().columns();
        let written = written(table, columns);
        let ranges = written.iter().map(|range| format!("\"{}\"", range.range_id)).collect::<Vec<_>>().join(",");
        let read = "RangeId=NRange,LogicalSourceId=NRange,CollectedUntil=now()-1m";
        copies.append(PUBLICATIONS, "NRange:string", &ranges, read);
        if table != PUBLICATIONS {
            copies.append(table, "NRange:string", &ranges, "RangeId=NRange");
        }
        let columns = columns.iter().map(|column| column.name.as_str()).collect::<Vec<_>>().join(",");
        for some in written.chunks(20) {
            let again = some.iter().map(|Written { range_id, changed }| {
                let replaced = changed.map(|column| format!(" | extend {}", other(column))).unwrap_or_default();
                format!("({table} | where RangeId == \"{range_id}\"{replaced} | project {columns})")
            });
            let again = again.collect::<Vec<_>>().join(",\n");
            emulator.management(true, &format!(".append {table} <|\nunion {again}"));
        }
        let shown = async |view: &str, column: &str| {
            // The incidents are asked for by their episodes. Here that is every one.
            let episodes = match view {
                "EpisodeRows" => "(CulpritIncidentsV1 | distinct EpisodeId),",
                _ => "",
            };
            let rows = copies.strings(format!("{name}{view}({episodes}now()) | distinct {column}"), &[column]).await;
            rows.into_iter().map(|mut row| row.remove(0)).collect::<Vec<_>>()
        };
        assert_withheld(view, &written, &shown(view, "RangeId").await);
        if table == PUBLICATIONS {
            assert_withheld("AnalysisReads", &written, &shown("AnalysisReads", "RangeId").await);
            assert_withheld("Sources", &written, &shown("Sources", "LogicalSourceId").await);
            assert_eq!(shown("Names", "ConnectionAlias").await, [description.display.connection_alias.as_str()]);
        }
    }
}

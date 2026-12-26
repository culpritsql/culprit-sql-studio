use super::{date_forwarded, mark_rebuilds};
use crate::catalog::index_operations::summary::summarize;
use crate::catalog::reads::index_operations::{Layout, decode, fixture};
use crate::row::{Val, replace};
use culprit_model::{
    CountedFrom, CounterStart, IndexState, UtcInstant,
    catalog::{IndexStat, TableStat},
};

#[test]
fn a_disabled_index_with_counters_may_be_getting_a_new_build() {
    let [layout, _] = Layout::declared_layouts();
    let counted = replace(&fixture::row(), &[("index_name", Val::Text("ix_back".into())), ("index_id", Val::Int(2))]);
    let summary = summarize(&[decode(&counted, &layout).unwrap()]).unwrap();
    let state = |name: &str, disabled: bool| {
        let mut index: IndexStat = serde_json::from_value(serde_json::json!({
            "schema": "dbo", "table": "Orders", "name": name, "kind": "nonclustered", "columns": ["state"],
            "include": [], "is_unique": false, "is_primary_key": false, "is_clustered": false, "is_disabled": disabled
        }))
        .unwrap();
        mark_rebuilds(&summary, std::iter::once(&mut index));
        index.state
    };
    assert_eq!(state("ix_back", true), Some(IndexState::MaybeBuilding));
    assert_eq!(state("ix_off", true), None, "nobody was rebuilding it");
    assert_eq!(state("ix_back", false), None, "it serves queries");
}

#[test]
fn a_table_counted_on_two_connections_keeps_the_earlier_start_or_none() {
    let at = |day: u32| UtcInstant::parse(&format!("2026-10-{day:02}T12:00:00Z")).unwrap();
    let dated = |usage: Option<u32>, forwarded: Option<u32>, fetches: Option<f64>| {
        let mut table: TableStat =
            serde_json::from_value(serde_json::json!({"schema": "dbo", "name": "Orders", "has_primary_key": false}))
                .unwrap();
        table.counted_from = usage.map(|day| CountedFrom { at: at(day), proof: CounterStart::ServerStart });
        table.forwarded_fetches = fetches;
        date_forwarded(forwarded.map(at).as_ref(), std::iter::once(&mut table));
        table.counted_from.map(|from| from.at)
    };
    assert_eq!(dated(Some(9), Some(4), Some(1.0)), Some(at(4)), "a rate over the longer time is never too high");
    assert_eq!(dated(Some(4), Some(9), Some(1.0)), Some(at(4)));
    assert_eq!(dated(Some(4), None, Some(1.0)), None);
    assert_eq!(dated(None, Some(4), Some(1.0)), None);
    assert_eq!(dated(Some(4), None, None), Some(at(4)), "no fetch was counted there");
}

use super::mark_rebuilds;
use crate::catalog::index_operations::summary::summarize;
use crate::catalog::reads::index_operations::{Layout, decode, fixture};
use crate::row::{Val, replace};
use culprit_model::{IndexState, catalog::IndexStat};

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

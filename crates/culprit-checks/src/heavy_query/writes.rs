//! Resolve all write advice against one admitted target. A bare table name shared by
//! several schemas cannot select another table's indexes or triggers.

use super::{Context, QueryProof, TriggerEvent, admitted_plan};
use crate::indexes::insert::{Conflict, Insert};
use crate::table_catalog::TableCatalogIndex;
use culprit_model::{catalog::TableStat, workload::QueryStat};
use culprit_plans::insights::PlanInput;

/// Evidence for an admitted write. Only the checks reading the statement can populate it.
#[derive(Default)]
pub struct WriteFacts {
    insert: Option<Insert>,
    pub(super) repeats_insert_key: bool,
    pub(super) unused_indexes: Vec<String>,
    pub(super) triggers: Option<(String, TriggerEvent, Vec<String>)>,
}

impl WriteFacts {
    pub(super) fn observe(cx: &Context<'_>, query: &QueryStat, proof: &QueryProof) -> Self {
        let grammar = cx.profile.grammar();
        let snapshot = cx.snapshot;
        let mut facts = Self {
            insert: Insert::observe(&query.text, grammar),
            repeats_insert_key: proof.verb == Some("insert"),
            ..Default::default()
        };
        let catalog = cx.tables.get_or_init(|| TableCatalogIndex::build(&snapshot.tables, grammar));
        let plan = admitted_plan(query, proof).map(PlanInput::wire);
        let Ok(Some(target)) = catalog.write_target(query, plan, &snapshot.server.database, grammar) else {
            return facts;
        };
        let table = &snapshot.tables[target.table];
        facts.repeats_insert_key = target.verb == "insert"
            && facts.insert.as_ref().is_none_or(|input| input.key(target.indexes(snapshot)).can_repeat());
        facts.unused_indexes = target
            .indexes(snapshot)
            .filter(|index| cx.catalog.usage().proves_unused(index, snapshot.taken_at.as_str()))
            .map(|index| index.name.clone())
            .collect();
        facts.triggers = target_table_triggers(table, target.verb);
        facts
    }

    pub(super) fn conflict(&self) -> Conflict {
        self.insert.as_ref().map(|input| input.conflict).unwrap_or_default()
    }

    pub(super) fn inserts_one_row(&self) -> bool {
        self.insert.as_ref().is_some_and(|input| input.values_rows == Some(1))
    }
}

fn target_table_triggers(table: &TableStat, verb: &str) -> Option<(String, TriggerEvent, Vec<String>)> {
    let (wanted, event): (&[char], TriggerEvent) = match verb {
        "insert" => (&['I'], TriggerEvent::Insert),
        "update" => (&['U'], TriggerEvent::Update),
        "delete" => (&['D'], TriggerEvent::Delete),
        "merge" | "replace" => (&['I', 'U', 'D'], TriggerEvent::Write),
        _ => return None,
    };
    let storage = table.storage.as_ref()?;
    let names = trigger_names(storage.parsed_options(), wanted);
    (!names.is_empty()).then_some((table.name.clone(), event, names))
}

/// An empty event suffix preserves a known trigger with unknown events. It cannot prove a particular write fires it.
fn trigger_names(options: culprit_model::catalog::TableOptions<'_>, wanted: &[char]) -> Vec<String> {
    let mut names: Vec<String> = options
        .triggers()
        .filter(|(_, events)| wanted.iter().any(|w| events.contains(*w)))
        .map(|(name, _)| name.to_string())
        .collect();
    names.sort();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use super::trigger_names;
    use culprit_model::catalog::{TableOptions, options::trigger};

    #[test]
    fn a_trigger_with_unknown_events_proves_no_write_association() {
        let options = [trigger("unknown", ""), trigger("orders", "U"), trigger("mixed", "IDU")];
        let table = TableOptions::new(&options);
        assert_eq!(trigger_names(table, &['U']), ["mixed", "orders"]);
        assert_eq!(trigger_names(table, &['I']), ["mixed"]);
        assert!(trigger_names(TableOptions::new(&options[..1]), &['I', 'U', 'D']).is_empty());
        assert!(trigger_names(TableOptions::default(), &['I']).is_empty());
    }
}

//! What a scan has to know before anybody can say on which conditions the server had to guess.

use culprit_model::{
    EngineId,
    catalog::TableMatch,
    plan::{PlanRelationName, PortablePlan},
};

/// The rows of a table below which nobody notices a wrong guess.
pub const SMALL_TABLE_ROWS: f64 = 1_000.0;

/// The place among `tables` (schema and name of each) of the one that a step of a plan reads.
pub fn table_of_step<'t>(
    tables: impl Iterator<Item = (&'t str, &'t str)>,
    database: &str,
    named: &PlanRelationName,
) -> Option<usize> {
    let schema = if named.schema.is_none() && named.catalog.is_none() {
        None
    } else {
        Some(crate::index_findings::relation_target_in(database, named)?.0)
    };
    TableMatch::find(tables, schema, named.relation.as_str())?.position()
}

/// Whether a plan says of each condition on a table how much of it the server expected to keep. The table has to be known
/// with its size, and a small one needs no share.
pub fn guesses_are_known<'t>(
    plan: &PortablePlan,
    engine: &EngineId,
    database: &str,
    tables: impl Iterator<Item = (&'t str, &'t str, Option<f64>)> + Clone,
) -> bool {
    let rows_of = |named| {
        let position = table_of_step(tables.clone().map(|(schema, name, _)| (schema, name)), database, named)?;
        tables.clone().nth(position)?.2
    };
    plan.engine == *engine
        && plan
            .nodes()
            .into_iter()
            .filter(|node| node.predicate.is_some())
            .filter_map(|node| Some((node, node.names.relation.as_ref()?)))
            .all(|(node, named)| {
                rows_of(named)
                    .is_some_and(|rows| rows < SMALL_TABLE_ROWS || node.facts().estimated_filtered_percent.is_some())
            })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{plan_of, step};
    use culprit_model::plan::NodeKind;

    const TABLES: [(&str, &str, Option<f64>); 6] = [
        ("app", "orders", Some(5_000.0)),
        ("app", "states", Some(999.0)),
        ("app", "batches", Some(1_000.0)),
        ("app", "events", None),
        ("app", "archive", Some(5_000.0)),
        ("app", "Archive", Some(5_000.0)),
    ];

    fn known(table: &str, expected_percent: Option<f64>) -> bool {
        let engine = EngineId::from_static("made-up");
        let mut root = step(NodeKind::Scan, 1.0);
        root.predicate = Some("state = 1".into());
        root.facts.estimated_filtered_percent = expected_percent;
        let plan = plan_of(engine.clone(), root, "app", table);
        assert!(!guesses_are_known(&plan, &EngineId::from_static("another"), "app", TABLES.into_iter()));
        guesses_are_known(&plan, &engine, "app", TABLES.into_iter())
    }

    #[test]
    fn only_a_unique_unqualified_table_can_be_inferred_from_its_name() {
        let ident = |name| Some(culprit_model::SqlIdent::new(name).unwrap());
        let target = |catalog, schema| {
            let named = PlanRelationName { catalog, schema, relation: culprit_model::SqlIdent::new("orders").unwrap() };
            table_of_step(TABLES.iter().map(|(schema, name, _)| (*schema, *name)), "shop", &named)
        };
        assert_eq!(target(None, None), Some(0));
        assert_eq!(target(None, ident("archive")), None);
        assert_eq!(target(ident("elsewhere"), None), None);
        assert_eq!(target(ident("shop"), ident("app")), Some(0));
    }

    #[test]
    fn a_condition_needs_its_table_the_size_and_the_share_that_the_server_expected() {
        assert!(known("orders", Some(10.0)) && !known("orders", None));
        assert!(known("states", None), "it is small");
        assert!(!known("batches", None), "one thousand rows already needs a selectivity estimate");
        assert!(!known("events", Some(10.0)), "nobody knows how large it is");
        assert!(!known("customers", Some(10.0)), "the scan has no such table");
        assert!(!known("archive", Some(10.0)), "two tables have this name");
    }
}

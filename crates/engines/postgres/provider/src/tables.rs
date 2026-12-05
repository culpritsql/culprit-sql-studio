//! Table sizes for plans. PostgreSQL's estimated plans say how many rows a scan expects to return, not how many it
//! reads: a sequential scan reads the whole table. The planner's own statistics (`pg_class.reltuples`) say how big
//! that is, so a scan expecting five rows of a two-million-row table reads as what it is.
//!
//! Two scans in a generic plan don't read what they show, and get no rows read: a partition under an Append (a generic
//! plan lists every partition; the ones the parameters rule out are pruned only when it runs), and a scan whose filter
//! compares a column with a parameter by a range or a pattern (planned with a default selectivity, where the real value
//! may well have used an index).

use std::collections::HashMap;

use crate::native_plan::{guessed_selectivity, parameter_guess};
use crate::read::QueryRead;
use culprit_core::{NodeKind, Plan, PlanNode, t};

type TableKey = (Option<String>, String);

const SIZES_SQL: &str = "SELECT n.nspname::text AS schema, c.relname::text AS name, c.reltuples::float8 AS rows,
       c.relispartition AS partition, c.relpages::float8 AS pages,
       ARRAY(SELECT DISTINCT a.attname::text FROM pg_index x
               JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attnum = ANY(x.indkey)
              WHERE x.indrelid = c.oid) AS indexed
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('r', 'm', 'p')
   AND ((n.nspname || '.' || c.relname) = ANY($1) OR (c.relname = ANY($1) AND pg_table_is_visible(c.oid)))";

/// What the catalog says about a scanned table.
#[derive(Clone, Debug, PartialEq)]
struct Size {
    /// The planner's count of its rows; `None` where the catalog hasn't counted them.
    rows: Option<f64>,
    /// A partition of a partitioned table.
    partition: bool,
    /// The columns its indexes have in their keys; `None` where that isn't known.
    indexed: Option<Vec<String>>,
}

/// The planner's count of a table's rows from the catalog: `reltuples`, unknown when it is -1 (never analyzed) or when
/// it is 0 with no pages counted either (never vacuumed or analyzed: the planner then estimates from the file's size,
/// and a catalog table it reads that way shows 0 rows where it expects hundreds).
fn counted_rows(reltuples: f64, relpages: Option<f64>) -> Option<f64> {
    (reltuples > 0.0 || (reltuples == 0.0 && relpages.is_some_and(|p| p > 0.0))).then_some(reltuples)
}

/// Fill `table_rows` on the plan's scans, and `rows_read` on sequential scans an estimated plan left without one.
/// Best effort: a failed lookup leaves the plan as it was.
pub async fn fill(client: &mut impl QueryRead, plan: &mut Plan) {
    let mut names: Vec<String> = plan
        .nodes()
        .into_iter()
        .filter(|n| matches!(n.kind, NodeKind::Scan | NodeKind::Seek))
        .filter_map(table_key)
        .map(|(schema, name)| schema.map_or_else(|| name.clone(), |schema| format!("{schema}.{name}")))
        .collect();
    names.sort();
    names.dedup();
    if names.is_empty() {
        return;
    }
    // The names are bound as one text[] parameter, never spliced into the SQL.
    let Ok(rows) = client.query_text_array(SIZES_SQL, names, culprit_core::limits::MAX_RESULT_ROWS).await else {
        return;
    };
    let mut collected: HashMap<TableKey, Option<Size>> = HashMap::new();
    for row in rows {
        let (Ok(schema), Ok(name), Ok(count)) =
            (row.try_get::<_, String>(0), row.try_get::<_, String>(1), row.try_get::<_, f64>(2))
        else {
            continue;
        };
        let partition = row.try_get::<_, bool>(3).unwrap_or(false);
        let pages = row.try_get::<_, f64>(4).ok();
        let indexed = row.try_get::<_, Vec<String>>(5).ok();
        let size = Size { rows: counted_rows(count, pages), partition, indexed };
        for key in [(None, name.clone()), (Some(schema), name)] {
            collected.entry(key).and_modify(|known| *known = None).or_insert_with(|| Some(size.clone()));
        }
    }
    let sizes = collected.into_iter().filter_map(|(key, size)| Some((key, size?))).collect();
    plan.edit_portable(|plan| {
        apply(&mut plan.root, &sizes, false);
        Ok(())
    })
    .expect("catalog annotations preserve the plan shape");
}

/// Whether one of the table's indexes has a column that a condition planned on the guess names in its key: only then
/// may a real value for its parameter let the planner read through an index instead. A condition the planner estimated
/// from statistics (`(id % $1) = $2`) says nothing of it. False where the table's indexes aren't known.
fn index_may_serve(filter: &str, indexed: Option<&[String]>) -> bool {
    let Some(indexed) = indexed else { return false };
    let mut words = Vec::new();
    for condition in filter.split(" AND ").filter(|c| guessed_selectivity(c)) {
        let mut word = String::new();
        for c in condition.chars().chain(std::iter::once(' ')) {
            if c.is_alphanumeric() || c == '_' {
                word.push(c);
            } else if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
        }
    }
    words.iter().any(|w| indexed.iter().any(|col| col.trim_matches('"').eq_ignore_ascii_case(w)))
}

/// Said on a partition's scan under an Append in a generic plan, instead of rows read.
fn unpruned() -> String {
    t!("provider.postgres.plan.unpruned")
}
/// Said on a scan whose filter compares a column with a parameter by a range, a pattern or ANY, instead of rows read,
/// where an index of its table has a column the filter names.
fn guessed_index() -> String {
    t!("provider.postgres.plan.guessed_index")
}
/// Said on any other step whose condition compares a column with a parameter that way.
fn guessed_step() -> String {
    t!("provider.postgres.plan.guessed")
}

fn table_key(node: &PlanNode) -> Option<TableKey> {
    let name = node.names.relation.as_ref()?;
    if name.catalog.is_some() {
        return None;
    }
    Some((name.schema.as_ref().map(|schema| schema.as_str().to_owned()), name.relation.as_str().to_owned()))
}

fn apply(node: &mut PlanNode, sizes: &HashMap<TableKey, Size>, under_append: bool) {
    // Rows a run measured aren't a guess, whatever the plan was planned with.
    let guessed = parameter_guess(node).is_some();
    let size = table_key(node).and_then(|name| sizes.get(&name));
    if node.act_rows.is_some() || (!guessed && (node.predicate.is_some() || node.seek_predicate.is_some())) {
        node.facts_mut().selectivity_guess = None;
        node.props.remove(culprit_core::GUESSED_SELECTIVITY);
    }
    if node.act_rows.is_some() || size.is_some_and(|s| !under_append || !s.partition) {
        node.facts_mut().partition_pruning = None;
        node.props.remove(culprit_core::NOT_READ_IN_FULL);
    }
    if let Some(size) = size {
        if size.rows.is_some() {
            node.table_rows = size.rows;
        }
        if node.kind == NodeKind::Scan
            && node.op.contains("Seq Scan")
            && node.rows_read.is_none()
            && node.act_rows.is_none()
        {
            if under_append && size.partition {
                let text = unpruned();
                node.facts_mut().partition_pruning = Some(text.clone());
                node.props.insert(culprit_core::NOT_READ_IN_FULL.into(), text);
            } else if guessed {
                // A note never promises an index the table doesn't have.
                let filter = node.predicate.as_deref().unwrap_or_default();
                let text =
                    if index_may_serve(filter, size.indexed.as_deref()) { guessed_index() } else { guessed_step() };
                node.facts_mut().selectivity_guess = Some(text.clone());
                node.props.insert(culprit_core::GUESSED_SELECTIVITY.into(), text);
            } else if let Some(rows) = size.rows {
                // A total over its runs: a scan on a nested loop's inner side reads the table once per outer row.
                node.rows_read = Some(rows * node.runs());
            }
        }
    }
    if guessed && node.facts().selectivity_guess.is_none() {
        let text = guessed_step();
        node.facts_mut().selectivity_guess = Some(text.clone());
        node.props.insert(culprit_core::GUESSED_SELECTIVITY.into(), text);
    }
    let append = under_append || node.op.ends_with("Append");
    for child in node.children.iter_mut() {
        apply(child, sizes, append);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::PlanKind;

    #[test]
    fn measured_rows_withdraw_saved_generic_pruning_and_default_guess_annotations() {
        let json = r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Schema":"public",
            "Plan Rows":10,"Total Cost":100,"Filter":"(created_at > $1)"}}]"#;
        let mut plan = crate::native_plan::parse(json, PlanKind::Generic, None).unwrap();
        plan.edit_portable(|plan_fields| {
            apply(&mut plan_fields.root, &sizes(&[("public", "orders", 100000.0, true)]), true);
            Ok(())
        })
        .unwrap();
        assert!(plan.root.facts().partition_pruning.is_some());
        assert!(plan.root.facts().selectivity_guess.is_some());
        plan.edit_portable(|plan_fields| {
            plan_fields.kind = PlanKind::Actual;
            plan_fields.root.act_rows = Some(10.0);
            plan_fields.root.act_executions = Some(1.0);
            Ok(())
        })
        .unwrap();
        plan.edit_portable(|plan_fields| {
            apply(&mut plan_fields.root, &sizes(&[("public", "orders", 100000.0, true)]), true);
            Ok(())
        })
        .unwrap();
        assert_eq!(plan.root.facts().partition_pruning, None);
        assert_eq!(plan.root.facts().selectivity_guess, None);
        assert!(!plan.root.props.contains_key(culprit_core::NOT_READ_IN_FULL));
        assert!(!plan.root.props.contains_key(culprit_core::GUESSED_SELECTIVITY));
    }

    fn sizes(entries: &[(&str, &str, f64, bool)]) -> HashMap<TableKey, Size> {
        entries
            .iter()
            .map(|(schema, name, rows, partition)| {
                (
                    (Some((*schema).to_owned()), (*name).to_owned()),
                    Size { rows: Some(*rows), partition: *partition, indexed: None },
                )
            })
            .collect()
    }

    #[test]
    fn a_sequential_scan_reads_the_whole_table() {
        let roster = culprit_portable_roster::builtin_roster();
        let json = r#"[{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Schema": "public",
            "Plan Rows": 5, "Total Cost": 4500.0, "Filter": "(customer_id = $1)"}}]"#;
        let mut plan = crate::native_plan::parse(json, PlanKind::Generic, Some("SELECT 1")).unwrap();
        plan.edit_portable(|plan_fields| {
            apply(&mut plan_fields.root, &sizes(&[("public", "orders", 2_000_000.0, false)]), false);
            Ok(())
        })
        .unwrap();
        assert_eq!(plan.root.table_rows, Some(2_000_000.0));
        assert_eq!(plan.root.rows_read, Some(2_000_000.0));
        // And the plan's insights now see a scan that throws almost everything away.
        let found = culprit_core::analysis::plan_presentation::insights_in(
            culprit_core::analysis::plan_presentation::PlanInput::from_view(
                culprit_core::engines::PlanView::resolve(&plan, &roster).unwrap(),
            ),
        )
        .unwrap()
        .items;
        assert!(
            found.iter().any(|i| i.rule.as_str() == "scan-filter"),
            "{:?}",
            found.iter().map(|i| &i.rule).collect::<Vec<_>>()
        );
    }

    #[test]
    fn partitions_a_generic_plan_lists_are_not_read_in_full() {
        let roster = culprit_portable_roster::builtin_roster();
        // A generic plan can't prune partitions: it lists every one under the Append, though only the partition the
        // parameter picks is read when it runs.
        let json = r#"[{"Plan": {"Node Type": "Append", "Plan Rows": 10, "Total Cost": 9000.0, "Plans": [
            {"Node Type": "Seq Scan", "Relation Name": "events_2026_09", "Schema": "public", "Plan Rows": 5,
             "Total Cost": 4500.0, "Filter": "(tenant_id = $1)"},
            {"Node Type": "Seq Scan", "Relation Name": "events_2026_10", "Schema": "public", "Plan Rows": 5,
             "Total Cost": 4500.0, "Filter": "(tenant_id = $1)"}]}}]"#;
        let mut plan = crate::native_plan::parse(json, PlanKind::Generic, Some("SELECT 1")).unwrap();
        let known =
            sizes(&[("public", "events_2026_09", 2_000_000.0, true), ("public", "events_2026_10", 1_500_000.0, true)]);
        plan.edit_portable(|plan_fields| {
            apply(&mut plan_fields.root, &known, false);
            Ok(())
        })
        .unwrap();
        for scan in &plan.root.children {
            assert!(scan.table_rows.is_some());
            assert_eq!(scan.rows_read, None);
            assert!(scan.props.contains_key("Partition Pruning"));
        }
        let found = culprit_core::analysis::plan_presentation::insights_in(
            culprit_core::analysis::plan_presentation::PlanInput::from_view(
                culprit_core::engines::PlanView::resolve(&plan, &roster).unwrap(),
            ),
        )
        .unwrap()
        .items;
        assert!(
            !found.iter().any(|i| i.rule.as_str() == "scan-filter"),
            "{:?}",
            found.iter().map(|i| &i.rule).collect::<Vec<_>>()
        );

        // A UNION ALL of two plain tables is an Append too; its scans do read their tables.
        let mut plan = crate::native_plan::parse(json, PlanKind::Generic, Some("SELECT 1")).unwrap();
        let tables = sizes(&[
            ("public", "events_2026_09", 2_000_000.0, false),
            ("public", "events_2026_10", 1_500_000.0, false),
        ]);
        plan.edit_portable(|plan_fields| {
            apply(&mut plan_fields.root, &tables, false);
            Ok(())
        })
        .unwrap();
        assert_eq!(plan.root.children[0].rows_read, Some(2_000_000.0));
    }

    #[test]
    fn a_range_on_a_parameter_is_a_guess_in_a_generic_plan() {
        let json = r#"[{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Schema": "public",
            "Plan Rows": 5, "Total Cost": 4500.0, "Filter": "(created_at > ($1)::timestamp with time zone)"}}]"#;
        let mut plan = crate::native_plan::parse(json, PlanKind::Generic, Some("SELECT 1")).unwrap();
        plan.edit_portable(|plan_fields| {
            apply(&mut plan_fields.root, &sizes(&[("public", "orders", 2_000_000.0, false)]), false);
            Ok(())
        })
        .unwrap();
        assert_eq!(plan.root.rows_read, None);
        assert!(plan.root.props.contains_key("Selectivity"));
    }

    // `WHERE created_at > now() - interval $1`: the parameter sits in arithmetic, and the range compares with a value
    // the generic plan doesn't know. Equality with such an expression isn't a default guess.
    #[test]
    fn a_parameter_inside_arithmetic_is_still_a_guess() {
        assert!(guessed_selectivity("(orders.created_at > (now() - $1))"));
        assert!(guessed_selectivity("(created_at > (now() - ($1)::interval))"));
        assert!(guessed_selectivity("((amount * $2) >= 100)"));
        assert!(guessed_selectivity("((name)::text ~~ (('%'::text || $1) || '%'::text))"));
        assert!(!guessed_selectivity("(id = ($1 + 1))"));
        assert!(!guessed_selectivity("((data ->> $1) = 'x'::text)"));

        let json = r#"[{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Schema": "public",
            "Plan Rows": 277777, "Total Cost": 4500.0, "Filter": "(orders.created_at > (now() - $1))"}}]"#;
        let mut plan = crate::native_plan::parse(json, PlanKind::Generic, Some("SELECT 1")).unwrap();
        plan.edit_portable(|plan_fields| {
            apply(&mut plan_fields.root, &sizes(&[("public", "orders", 2_000_000.0, false)]), false);
            Ok(())
        })
        .unwrap();
        assert_eq!(plan.root.rows_read, None);
        assert!(plan.root.facts().selectivity_guess.is_some());
    }

    // Aptabase EU P7: `= ANY($1)` in a generic plan rests on a guessed array length (10 values): the bitmap scan's 10
    // rows, and every share above it, are that guess. Marked on the steps whatever they are, so no share is stated.
    #[test]
    fn an_array_parameter_is_a_guess_on_any_step() {
        let json = r#"[{"Plan": {"Node Type": "Bitmap Heap Scan", "Relation Name": "apps", "Schema": "public",
            "Total Cost": 70.54, "Plan Rows": 10, "Recheck Cond": "((id)::text = ANY ($1))", "Plans": [
              {"Node Type": "Bitmap Index Scan", "Index Name": "PK_apps", "Total Cost": 38.90, "Plan Rows": 10,
               "Index Cond": "((id)::text = ANY ($1))"}]}}]"#;
        let mut plan = crate::native_plan::parse(json, PlanKind::Generic, Some("SELECT 1")).unwrap();
        plan.edit_portable(|plan_fields| {
            apply(&mut plan_fields.root, &sizes(&[("public", "apps", 6_285.0, false)]), false);
            Ok(())
        })
        .unwrap();
        let index_scan = &plan.root.children[0];
        assert!(index_scan.props[culprit_core::GUESSED_SELECTIVITY].contains("10 values for ANY"));
        assert!(plan.root.facts().selectivity_guess.is_some());
        let roster = culprit_portable_roster::builtin_roster();
        let view = culprit_core::engines::PlanView::resolve(&plan, &roster).unwrap();
        let admitted = culprit_core::analysis::plan_presentation::PlanInput::from_view(view);
        assert_eq!(admitted.step_share(index_scan), None);
        assert_eq!(admitted.step_share(&plan.root), None);
        // An equality on a parameter is estimated from statistics: no mark.
        let json = r#"[{"Plan": {"Node Type": "Index Scan", "Relation Name": "apps", "Schema": "public",
            "Index Name": "PK_apps", "Total Cost": 8.3, "Plan Rows": 1, "Index Cond": "((id)::text = $1)"}}]"#;
        let mut plan = crate::native_plan::parse(json, PlanKind::Generic, Some("SELECT 1")).unwrap();
        plan.edit_portable(|plan_fields| {
            apply(&mut plan_fields.root, &sizes(&[("public", "apps", 6_285.0, false)]), false);
            Ok(())
        })
        .unwrap();
        assert!(plan.root.facts().selectivity_guess.is_none());
    }

    // A guessed scan's note promises an index only where one of the table's indexes has a column the filter names.
    #[test]
    fn a_guess_note_never_promises_an_index_the_table_lacks() {
        let json = r#"[{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Schema": "public",
            "Plan Rows": 10000, "Total Cost": 45000.0, "Filter": "((o.note)::text ~~ $1)"}}]"#;
        let saved = crate::native_plan::parse(json, PlanKind::Generic, Some("SELECT 1")).unwrap();
        // The size and index columns a scan's lookup (`fill`) finds for the table.
        let note = |plan: &Plan, indexed: &[&str]| {
            let mut plan = plan.clone();
            let size = Size {
                rows: Some(2_000_000.0),
                partition: false,
                indexed: Some(indexed.iter().map(|c| c.to_string()).collect()),
            };
            plan.edit_portable(|plan_fields| {
                apply(&mut plan_fields.root, &HashMap::from([((Some("public".into()), "orders".into()), size)]), false);
                Ok(())
            })
            .unwrap();
            plan.root.props[culprit_core::GUESSED_SELECTIVITY].clone()
        };
        let none = note(&saved, &["status", "created_at"]);
        assert!(!none.contains("use an index"), "{none}");
        assert!(none.contains("rest on that guess"), "{none}");
        let some = note(&saved, &["note"]);
        assert!(some.contains("may well use an index"), "{some}");
        // Only the conditions planned on the guess count: the primary key on id serves none of these ranges.
        let json = r#"[{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Schema": "public",
            "Plan Rows": 1111, "Total Cost": 45000.0,
            "Filter": "((o.total >= $3) AND (o.customer_id > $4) AND ((o.id % $1) = $2))"}}]"#;
        let saved = crate::native_plan::parse(json, PlanKind::Generic, Some("SELECT 1")).unwrap();
        let text = note(&saved, &["id"]);
        assert!(!text.contains("use an index"), "{text}");
    }

    // reltuples 0 with no pages counted isn't a count: the planner reads the file's size instead (a catalog table it
    // expects 232 rows of). A saved plan's 0 where the planner expects rows is unknown too.
    #[test]
    fn a_zero_the_catalog_never_counted_is_unknown() {
        assert_eq!(counted_rows(0.0, Some(0.0)), None);
        assert_eq!(counted_rows(-1.0, Some(10.0)), None);
        assert_eq!(counted_rows(0.0, Some(3.0)), Some(0.0));
        assert_eq!(counted_rows(4580.0, Some(60.0)), Some(4580.0));
    }

    // A sort above a scan planned on a guess sorts the guess's rows: the plan can't say how many it will sort, and
    // states no share of its work for it.
    #[test]
    fn a_sort_of_a_guessed_scan_says_nothing_about_its_size() {
        let roster = culprit_portable_roster::builtin_roster();
        let json = r#"[{"Plan": {"Node Type": "Gather Merge", "Plan Rows": 666665, "Total Cost": 90000.0, "Plans": [
            {"Node Type": "Sort", "Plan Rows": 277777, "Total Cost": 80000.0, "Startup Cost": 79000.0,
             "Sort Key": ["note"], "Plans": [
              {"Node Type": "Seq Scan", "Relation Name": "orders", "Schema": "public", "Plan Rows": 277777,
               "Total Cost": 30000.0, "Filter": "(orders.created_at > (now() - $1))"}]}]}}]"#;
        let mut plan = crate::native_plan::parse(json, PlanKind::Generic, Some("SELECT 1")).unwrap();
        let rules = |plan: &culprit_core::Plan| {
            culprit_core::analysis::plan_presentation::insights_in(
                culprit_core::analysis::plan_presentation::PlanInput::from_view(
                    culprit_core::engines::PlanView::resolve(plan, &roster).unwrap(),
                ),
            )
            .unwrap()
            .items
            .into_iter()
            .map(|i| i.rule.as_str().to_owned())
            .collect::<Vec<_>>()
        };
        assert!(rules(&plan).contains(&"big-sort".to_string()), "{:?}", rules(&plan));
        plan.edit_portable(|plan_fields| {
            apply(&mut plan_fields.root, &sizes(&[("public", "orders", 2_000_000.0, false)]), false);
            Ok(())
        })
        .unwrap();
        assert!(!rules(&plan).contains(&"big-sort".to_string()), "{:?}", rules(&plan));
    }

    // What a generic plan's scans say instead of rows read, word for word.
    #[test]
    fn scan_notes_in_english() {
        let guess = "Planned with a default selectivity for its parameter (a fixed share of the rows for a range or a \
                     pattern, 10 values for ANY): ";
        let step = format!(
            "{guess}the rows it expects, and the cost of the steps above it, rest on that guess, not on the column's \
             statistics."
        );
        let index = format!("{guess}with a real value the planner may well use an index instead.");
        let json = r#"[{"Plan": {"Node Type": "Seq Scan", "Relation Name": "orders", "Schema": "public",
            "Plan Rows": 10000, "Total Cost": 45000.0, "Filter": "((o.note)::text ~~ $1)"}}]"#;
        let saved = crate::native_plan::parse(json, PlanKind::Generic, Some("SELECT 1")).unwrap();
        assert_eq!(parameter_guess(&saved.root).map(|s| s.to_string()), Some(step.clone()));
        let said = |indexed: Option<&[&str]>, partition: bool, under_append: bool| {
            let mut plan = saved.clone();
            let size = Size {
                rows: Some(2_000_000.0),
                partition,
                indexed: indexed.map(|columns| columns.iter().map(|c| c.to_string()).collect()),
            };
            plan.edit_portable(|plan_fields| {
                apply(
                    &mut plan_fields.root,
                    &HashMap::from([((Some("public".into()), "orders".into()), size)]),
                    under_append,
                );
                Ok(())
            })
            .unwrap();
            let facts = plan.root.facts();
            (facts.selectivity_guess.clone(), facts.partition_pruning.clone())
        };
        assert_eq!(said(Some(&["note"]), false, false), (Some(index), None));
        assert_eq!(said(None, false, false), (Some(step.clone()), None));
        assert_eq!(
            said(None, true, true),
            (
                Some(step),
                Some(
                    "Listed because the plan has no parameter values: partitions are pruned only when it runs, so this \
                     one may never be read."
                        .into()
                )
            )
        );
    }
}

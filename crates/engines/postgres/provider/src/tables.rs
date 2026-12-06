//! Driver lookup of catalog table sizes for plan annotation; SQL and plan walks live in Knowledge.
use std::collections::HashMap;

use crate::PostgresPlan;
use crate::read::QueryRead;
use culprit_postgres_knowledge::plan_tables::{self, TableKey, TableSize};

/// Fill `table_rows` on the plan's scans, and `rows_read` on sequential scans an estimated plan left without one.
/// Best effort: a failed lookup leaves the plan as it was.
pub async fn fill(client: &mut impl QueryRead, plan: &mut PostgresPlan) {
    let names = plan_tables::table_names(plan);
    if names.is_empty() {
        return;
    }
    // The names are bound as one text[] parameter, never spliced into the SQL.
    let Ok(rows) =
        client.query_text_array(plan_tables::TABLE_SIZES_SQL, names, culprit_model::limits::MAX_RESULT_ROWS).await
    else {
        return;
    };
    let mut collected: HashMap<TableKey, Option<TableSize>> = HashMap::new();
    for row in rows {
        let (Ok(schema), Ok(name), Ok(count)) =
            (row.try_get::<_, String>(0), row.try_get::<_, String>(1), row.try_get::<_, f64>(2))
        else {
            continue;
        };
        let partition = row.try_get::<_, bool>(3).unwrap_or(false);
        let pages = row.try_get::<_, f64>(4).ok();
        let indexed = row.try_get::<_, Vec<String>>(5).ok();
        let size = TableSize { rows: plan_tables::counted_rows(count, pages), partition, indexed };
        for key in [(None, name.clone()), (Some(schema), name)] {
            collected.entry(key).and_modify(|known| *known = None).or_insert_with(|| Some(size.clone()));
        }
    }
    let sizes = collected.into_iter().filter_map(|(key, size)| Some((key, size?))).collect();
    plan_tables::apply_table_sizes(plan, &sizes);
}

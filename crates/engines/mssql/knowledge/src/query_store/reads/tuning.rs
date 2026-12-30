//! Native tuning facts and app projection share one reader and one decoder per source.
mod declared;
pub mod native;
use crate::session::SqlServerSession;
use crate::workload_advice::RecommendedIndex;
use crate::workload_advice::capture::TuningRead;
pub use crate::workload_advice::capture::TuningSource as Kind;
pub use declared::Tuning;
pub use native::{Layout, read_kind};
pub async fn read<R: SqlServerSession>(reader: &mut R) -> TuningRead {
    let layout = Layout::read(reader).await;
    let mut stopped: Option<culprit_model::Error> = None;
    let mut parts = Vec::new();
    for kind in Kind::ALL {
        let result = match (&layout, &stopped) {
            (_, Some(error)) | (Err(error), _) => Err(error.clone()),
            (Ok(layout), None) => read_kind(reader, kind, layout, 10_000).await,
        };
        if let Err(error) = &result
            && crate::session::stops_remaining_reads(error)
        {
            stopped = Some(error.clone());
        }
        parts.push((kind, result));
    }
    TuningRead { plan_scope: layout.map(|layout| layout.plan_scope()).unwrap_or_default(), parts }
}

/// "[a],[b] ASC" → ["a", "b"]: a column list as SQL Server writes it, brackets and sort order dropped.
pub fn column_list(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut current, mut quoted) = (String::new(), false);
    for c in text.chars().chain([',']) {
        match c {
            '[' => quoted = true,
            ']' => quoted = false,
            ',' if !quoted => {
                let mut column = current.trim().to_string();
                for order in [" ASC", " DESC"] {
                    if column.to_ascii_uppercase().ends_with(order) {
                        column.truncate(column.len() - order.len());
                    }
                }
                let column = column.trim();
                if !column.is_empty() {
                    out.push(column.to_string());
                }
                current.clear();
            }
            _ => current.push(c),
        }
    }
    out
}

/// What's between the parentheses that open at `text`'s first `(`, and what follows them.
fn parenthesized(text: &str) -> Option<(&str, &str)> {
    let start = text.find('(')?;
    let mut depth = 0;
    for (i, c) in text[start..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&text[start + 1..start + i], &text[start + i + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}

/// The index in a recommendation's script: `CREATE NONCLUSTERED INDEX [name] ON [schema].[table] ([a], [b]) INCLUDE
/// ([c]) WITH (ONLINE = ON)` or `DROP INDEX [name] ON [schema].[table]`.
pub fn index_from_script(script: &str) -> Option<RecommendedIndex> {
    let upper = script.to_ascii_uppercase();
    let after_index = upper.find("INDEX ")? + "INDEX ".len();
    let on = after_index + upper[after_index..].find(" ON ")?;
    let name = script[after_index..on].trim().trim_matches(['[', ']']).to_string();
    let rest = &script[on + " ON ".len()..];
    let object_end = [rest.find(['(', ';']), rest.to_ascii_uppercase().find(" WITH")]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(rest.len());
    let object = column_list(&rest[..object_end].replace("].[", "],["));
    let (schema, table) = match object.as_slice() {
        [.., schema, table] => (schema.clone(), table.clone()),
        [table] => ("dbo".to_string(), table.clone()),
        [] => return None,
    };
    let after_object = &rest[object_end..];
    let keys = after_object.trim_start().starts_with('(').then(|| parenthesized(after_object)).flatten();
    let (columns, include) = match keys {
        Some((keys, after)) => {
            let include = after
                .trim_start()
                .to_ascii_uppercase()
                .starts_with("INCLUDE")
                .then(|| parenthesized(after).map(|(cols, _)| column_list(cols)))
                .flatten()
                .unwrap_or_default();
            (column_list(keys), include)
        }
        None => (Vec::new(), Vec::new()),
    };
    Some(RecommendedIndex { schema, table, name: (!name.is_empty()).then_some(name), columns, include })
}

/// The index an index recommendation is about: from its details, else from its script.
fn recommended_index(r: &crate::row::NativeRow, script: Option<&str>) -> Option<RecommendedIndex> {
    let from_script = script.and_then(index_from_script);
    let (Some(schema), Some(table)) = (r.str("index_schema"), r.str("index_table")) else { return from_script };
    let unquote = |s: String| s.trim().trim_matches(['[', ']']).to_string();
    let columns = r.str("index_columns").map(|c| column_list(&c)).unwrap_or_default();
    Some(RecommendedIndex {
        schema: unquote(schema),
        table: unquote(table),
        name: r.str("index_name").map(unquote).or_else(|| from_script.as_ref().and_then(|i| i.name.clone())),
        columns: if columns.is_empty() {
            from_script.as_ref().map(|i| i.columns.clone()).unwrap_or_default()
        } else {
            columns
        },
        include: r
            .str("included_columns")
            .map(|c| column_list(&c))
            .filter(|c| !c.is_empty())
            .or_else(|| from_script.as_ref().map(|i| i.include.clone()))
            .unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests;

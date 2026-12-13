//! Filtered-index parameter mismatch detection (`ParameterizedFilter`): when an existing filtered index would serve an
//! optimizer request if its queries wrote the filter's literal instead of passing a parameter.

use super::{Candidate, EngineAccess, IndexStat, QueryStat, compared_to, create_filtered_index_sql_in, widen_fix_in};
use crate::SnapshotDraft as Snapshot;

/// An existing filtered index that would serve a request if its queries wrote the filter as the index does. SQL Server
/// matches a filtered index to a query only through the literal in its filter (`is_deleted = 0`), never through a
/// parameter that could hold any value, so a query that passes the filter's column as a parameter makes the optimizer
/// ask for an index the table already has.
pub(crate) struct ParameterizedFilter<'a> {
    pub(crate) index: &'a IndexStat,
    /// The filter's conditions, each a column the queries pass as a parameter and the literal the index uses.
    pub(crate) conditions: Vec<(String, String)>,
    /// The request without the filter's columns: its equality columns in the index's order, then its range columns.
    pub(crate) keys: Vec<String>,
    /// Range columns the index has no key for after the equality ones: with the literal, it finds the rows by those
    /// and checks these on each.
    pub(crate) missing_range: Vec<String>,
}

pub(crate) use culprit_mssql::optimizer_index_check::Remainder;

impl ParameterizedFilter<'_> {
    pub(crate) fn columns(&self) -> Vec<String> {
        self.conditions.iter().map(|(column, _)| column.clone()).collect()
    }

    pub(crate) fn remainder(&self, include: &[String]) -> Remainder {
        culprit_mssql::optimizer_index_check::remaining_columns(
            &self.conditions,
            &self.keys,
            &self.missing_range,
            self.index.key_names().as_slice(),
            &self.index.include,
            include,
        )
    }

    /// The DDL for [`Self::remainder`], and the index it rebuilds rather than adds; `None` when nothing is left. The
    /// filter is kept either way: an index keyed on the filter's column would hold every row the filter leaves out.
    pub(crate) fn remainder_sql_in(
        &self,
        snapshot: &Snapshot,
        remainder: &Remainder,
        access: EngineAccess,
    ) -> Option<(culprit_model::SuggestedSql, Option<String>)> {
        self.remainder_sql_for(snapshot, remainder, access, access.profile())
    }

    fn remainder_sql_for(
        &self,
        snapshot: &Snapshot,
        remainder: &Remainder,
        access: EngineAccess,
        profile: &culprit_model::Profile,
    ) -> Option<(culprit_model::SuggestedSql, Option<String>)> {
        let index = self.index;
        match remainder {
            Remainder::Nothing => None,
            Remainder::Include(columns) => {
                widen_fix_in(snapshot, access, index, columns).sql.map(|sql| (sql, Some(index.name.clone())))
            }
            Remainder::Index { keys, include } => Some((
                create_filtered_index_sql_in(
                    snapshot,
                    &index.schema,
                    &index.table,
                    keys,
                    include,
                    index.filter.as_deref()?,
                    profile,
                )?
                .into(),
                None,
            )),
        }
    }
}

/// The filtered index on the request's table whose filter's columns the asking queries compare to parameters, and whose
/// leading keys are the request's other equality columns. Its keys may lack the request's range columns, and it may
/// lack included columns: [`ParameterizedFilter::remainder`] says what's left.
impl<'a> ParameterizedFilter<'a> {
    pub(crate) fn select(snapshot: &'a Snapshot, candidate: &Candidate, asking: &[&QueryStat]) -> Option<Self> {
        snapshot.indexes.iter().find_map(|index| {
            // A disabled index serves nothing, however its queries write the filter.
            if index.is_disabled
                || !index.schema.eq_ignore_ascii_case(&candidate.schema)
                || !index.table.eq_ignore_ascii_case(&candidate.table)
            {
                return None;
            }
            let conditions =
                culprit_mssql::index_filter::captured_equalities(index.filter_facts.as_ref(), index.filter.as_deref())?;
            let index_keys = || index.key_names().iter().map(|key| key.to_string()).collect();
            let (keys, missing_range) = candidate.parameterized_keys(&conditions, index_keys, |column| {
                asking.iter().any(|query| compares_to_parameter(&query.text, &candidate.table, column))
            })?;
            Some(Self { index, keys, missing_range, conditions })
        })
    }
}

/// Whether `text` compares `table`'s `column` to a parameter: `[column] = @p`, `t.column = @p` or `@p = column`.
pub(crate) fn compares_to_parameter(text: &str, table: &str, column: &str) -> bool {
    compared_to(text, table, column, |value| value.starts_with('@') && value.len() > 1)
}

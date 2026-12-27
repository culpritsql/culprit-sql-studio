//! What a check judges as one statement: a query, or all queries that are proven to be the same statement.
use culprit_model::workload::{
    QueryStat, Workload,
    family::{FamilyBasis, StatementFamily},
};
use std::collections::BTreeMap;

/// Each query is in one of them, so their work adds up without counting anything twice.
pub struct Judged<'s> {
    /// The place of `query` in the workload.
    pub position: usize,
    /// The one that took most time. A plan or a text is shown from it.
    pub query: &'s QueryStat,
    /// All of them, `query` too.
    pub queries: Vec<&'s QueryStat>,
    /// What the source recorded for the statement in the period. `None` where nobody asked, and where the queries only
    /// may be one statement.
    pub family: Option<&'s StatementFamily>,
}

impl<'s> Judged<'s> {
    pub fn alone(position: usize, query: &'s QueryStat) -> Self {
        Self { position, query, queries: vec![query], family: None }
    }

    /// Several IDs of the source are this one statement.
    pub fn is_several(&self) -> bool {
        self.queries.len() > 1
    }

    pub fn runs(&self) -> f64 {
        self.queries.iter().map(|query| query.executions).sum()
    }

    pub fn time_ms(&self) -> f64 {
        self.queries.iter().map(|query| query.total_time_ms).sum()
    }

    /// `None` when one of the parts isn't known.
    pub fn total(&self, part: impl Fn(&QueryStat) -> Option<f64>) -> Option<f64> {
        self.queries.iter().map(|query| part(query)).sum()
    }
}

/// `queries` are the ones to judge, with their places in the workload.
pub fn judged<'s>(
    workload: &'s Workload,
    queries: impl IntoIterator<Item = (usize, &'s QueryStat)>,
) -> Vec<Judged<'s>> {
    let recorded = workload.contributors.iter().flat_map(|ranked| &ranked.statements);
    let families: BTreeMap<_, _> = recorded.map(|family| (&family.id, family)).collect();
    let mut statements = Vec::<Judged<'s>>::new();
    let mut known = BTreeMap::new();
    for (position, query) in queries {
        let family = query.statement.as_ref().and_then(|id| families.get(id).copied());
        // The same hash without a text doesn't prove that two queries are one statement.
        let proven = family.filter(|family| family.basis == FamilyBasis::VerifiedDefinition);
        let Some(family) = proven else {
            statements.push(Judged::alone(position, query));
            continue;
        };
        let at = *known.entry(&family.id).or_insert(statements.len());
        match statements.get_mut(at) {
            Some(statement) => {
                if query.total_time_ms > statement.query.total_time_ms {
                    (statement.position, statement.query) = (position, query);
                }
                statement.queries.push(query);
            }
            None => statements.push(Judged { family: Some(family), ..Judged::alone(position, query) }),
        }
    }
    statements
}

#[cfg(test)]
mod tests;

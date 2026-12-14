//! Index a statement population once for all requests in an optimizer assessment.
use super::Candidate;
use culprit_check_kit::index_findings::relation_target_in;
use culprit_model::{plan::PlanIndexHint, workload::QueryStat};
use std::collections::{HashMap, HashSet};

type Table = (String, String);

fn table(schema: &str, name: &str) -> Table {
    (schema.to_ascii_lowercase(), name.to_ascii_lowercase())
}

fn hash(value: &str) -> Option<String> {
    let identity = value.trim();
    (!identity.is_empty() && !identity.eq_ignore_ascii_case(culprit_model::REDACTED_PLACEHOLDER))
        .then(|| value.to_ascii_lowercase())
}

struct Hint<'a> {
    position: usize,
    request: &'a PlanIndexHint,
}

/// Positions are always relative to the original workload. The caller supplies only
/// hints whose complete native plan was admitted by the active roster.
pub struct RequestWorkload<'a, Q> {
    queries: &'a [Q],
    hashes: HashMap<String, Vec<usize>>,
    hints: HashMap<Table, Vec<Hint<'a>>>,
}

impl<'a, P, C, V, W> RequestWorkload<'a, QueryStat<P, C, V, W>> {
    pub fn observe(
        database: &str,
        queries: &'a [QueryStat<P, C, V, W>],
        mut admitted_hints: impl FnMut(usize, &'a QueryStat<P, C, V, W>) -> Option<&'a [PlanIndexHint]>,
    ) -> Self {
        let mut workload = Self { queries, hashes: HashMap::new(), hints: HashMap::new() };
        for (position, query) in queries.iter().enumerate() {
            if let Some(key) = query.query_hash.as_deref().and_then(hash) {
                workload.hashes.entry(key).or_default().push(position);
            }
            let Some(hints) = admitted_hints(position, query) else { continue };
            for request in hints {
                let Some((schema, name)) =
                    request.target.as_ref().and_then(|target| relation_target_in(database, target))
                else {
                    continue;
                };
                workload.hints.entry(table(schema, name)).or_default().push(Hint { position, request });
            }
        }
        workload
    }

    /// Hash matches precede plan matches. Retain source order within each group
    /// and never attribute the same statement twice, even after requests merge.
    pub fn asking(&self, candidate: &Candidate) -> Vec<&'a QueryStat<P, C, V, W>> {
        let mut positions: Vec<_> = candidate
            .query_hashes
            .iter()
            .filter_map(|value| hash(value))
            .filter_map(|key| self.hashes.get(&key))
            .flatten()
            .copied()
            .collect();
        positions.sort_unstable();
        positions.dedup();
        let hints = self
            .hints
            .get(&table(&candidate.schema, &candidate.table))
            .into_iter()
            .flatten()
            .filter(|hint| candidate.matches_lookup(hint.request))
            .map(|hint| hint.position);
        let mut seen = HashSet::new();
        positions
            .into_iter()
            .chain(hints)
            .map(|position| &self.queries[position])
            .filter(|query| seen.insert(query.id.as_str()))
            .collect()
    }
}

//! Merge captured index requests and qualify their query links.
use culprit_model::{
    Severity, SqlIdent,
    catalog::MissingIndex,
    plan::{PlanIndexHint, SCAN_ROWS},
};
use std::collections::BTreeSet;

pub struct Candidate {
    pub schema: String,
    pub table: String,
    pub equality: Vec<String>,
    pub inequality: Vec<String>,
    pub include: Vec<String>,
    pub seeks: f64,
    pub scans: f64,
    pub weight: f64,
    pub impact_pct: f64,
    pub query_hashes: Vec<String>,
    /// The optimizer requests merged into this candidate, its own first.
    pub requests: Vec<MissingIndex>,
}

impl Candidate {
    fn from(m: &MissingIndex) -> Candidate {
        Candidate {
            schema: m.schema.clone(),
            table: m.table.clone(),
            equality: m.equality.clone(),
            inequality: m.inequality.clone(),
            include: m.include.clone(),
            seeks: m.seeks,
            scans: m.scans,
            weight: m.avg_query_cost * (m.avg_impact_pct / 100.0) * (m.seeks + m.scans),
            impact_pct: m.avg_impact_pct,
            query_hashes: m.query_hashes.clone(),
            requests: vec![m.clone()],
        }
    }

    pub fn keys(&self) -> Vec<String> {
        self.equality.iter().chain(self.inequality.iter()).cloned().collect()
    }

    fn same_table(&self, other: &Candidate) -> bool {
        self.schema.eq_ignore_ascii_case(&other.schema) && self.table.eq_ignore_ascii_case(&other.table)
    }

    /// The index built for `other` (its [`Candidate::keys`], the order the DDL writes them) serves `self` as well as
    /// self's own would: it leads with self's equality columns, in any order, then self's range columns in order. Only
    /// then can self's queries seek it; an index that merely contains self's columns further along (`(CustomerId,
    /// Status)` for a request on `Status`) could only be scanned, so the two stay apart and keep their own counts.
    fn covered_by(&self, other: &Candidate) -> bool {
        if !self.same_table(other) {
            return false;
        }
        let theirs = other.keys();
        let n = self.equality.len();
        theirs.len() >= n + self.inequality.len()
            && lower_set(&theirs[..n]) == lower_set(&self.equality)
            && self.inequality.iter().zip(&theirs[n..]).all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    fn absorb(&mut self, other: Candidate) {
        let keys = lower_set(&self.keys());
        for c in other.include.into_iter().chain(other.inequality) {
            let lc = c.to_ascii_lowercase();
            if !keys.contains(&lc) && !self.include.iter().any(|i| i.eq_ignore_ascii_case(&c)) {
                self.include.push(c);
            }
        }
        self.seeks += other.seeks;
        self.scans += other.scans;
        self.weight += other.weight;
        self.impact_pct = self.impact_pct.max(other.impact_pct);
        self.query_hashes.extend(other.query_hashes);
        self.requests.extend(other.requests);
    }
}

pub fn merge_candidates<'a>(requests: impl IntoIterator<Item = &'a MissingIndex>) -> Vec<Candidate> {
    let mut all: Vec<Candidate> = requests
        .into_iter()
        .filter(|m| m.seeks + m.scans >= 10.0 && m.avg_impact_pct >= 10.0)
        .map(Candidate::from)
        .collect();
    all.sort_by(|a, b| b.keys().len().cmp(&a.keys().len()).then(b.weight.total_cmp(&a.weight)));
    let mut merged: Vec<Candidate> = Vec::new();
    for c in all {
        match merged.iter_mut().find(|m| c.covered_by(m)) {
            Some(target) => target.absorb(c),
            None => merged.push(c),
        }
    }
    merged
}

pub(super) fn lower_set(columns: &[String]) -> BTreeSet<String> {
    columns.iter().map(|column| column.to_ascii_lowercase()).collect()
}

impl Candidate {
    pub fn linked_queries<'a, Q: 'a>(
        &self,
        queries: &'a [Q],
        id: impl Fn(&Q) -> &str,
        query_hash: impl Fn(&Q) -> Option<&str>,
        hints: impl Fn(&'a Q) -> Option<&'a [PlanIndexHint]>,
    ) -> Vec<&'a Q> {
        queries
            .iter()
            .filter(|query| {
                query_hash(query)
                    .is_some_and(|hash| self.query_hashes.iter().any(|candidate| candidate.eq_ignore_ascii_case(hash)))
            })
            .chain(
                queries
                    .iter()
                    .filter(|query| hints(query).is_some_and(|hints| hints.iter().any(|hint| self.matches_hint(hint)))),
            )
            .fold(Vec::<&'a Q>::new(), |mut linked, query| {
                if !linked.iter().any(|prior| id(prior) == id(query)) {
                    linked.push(query);
                }
                linked
            })
    }

    fn matches_hint(&self, hint: &PlanIndexHint) -> bool {
        let table_ok = hint.target.as_ref().is_some_and(|relation| {
            relation.relation.as_str().eq_ignore_ascii_case(&self.table)
                && relation.schema.as_ref().is_some_and(|schema| schema.as_str().eq_ignore_ascii_case(&self.schema))
        });
        let equal = |keys: &[SqlIdent], columns: &[String]| {
            keys.iter().map(|key| key.as_str().to_ascii_lowercase()).collect::<BTreeSet<_>>() == lower_set(columns)
        };
        let same = |equality: &[String], inequality: &[String]| {
            equal(&hint.equality, equality) && equal(&hint.inequality, inequality)
        };
        table_ok
            && (same(&self.equality, &self.inequality)
                || self.requests.iter().any(|request| same(&request.equality, &request.inequality)))
    }
}

pub fn too_small_to_index(
    rows: Option<f64>,
    severity: impl FnOnce() -> Severity,
    recommended_create: impl FnOnce() -> bool,
) -> bool {
    rows.is_some_and(|rows| rows < SCAN_ROWS) && severity() == Severity::Low && !recommended_create()
}

pub fn permits_table_advice(
    table_source_unreadable: bool,
    indexed_view_or_unreadable: impl FnOnce() -> bool,
    matching_tables: impl FnOnce() -> usize,
) -> bool {
    !table_source_unreadable && !indexed_view_or_unreadable() && matching_tables() == 1
}

/// An absent setting is unknown and supplies no reason to recommend row versioning.
pub fn read_committed_snapshot_off(value: Option<&str>) -> bool {
    value.is_some_and(|value| !matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"))
}

impl Candidate {
    pub fn parameterized_keys(
        &self,
        conditions: &[(String, String)],
        index_keys: impl FnOnce() -> Vec<String>,
        query_passes_parameter: impl Fn(&str) -> bool,
    ) -> Option<(Vec<String>, Vec<String>)> {
        let all_passed = conditions.iter().all(|(column, _)| {
            self.equality.iter().any(|key| key.eq_ignore_ascii_case(column)) && query_passes_parameter(column)
        });
        if !all_passed {
            return None;
        }
        let in_filter = |key: &&String| conditions.iter().any(|(column, _)| column.eq_ignore_ascii_case(key));
        let equality: Vec<_> = self.equality.iter().filter(|key| !in_filter(key)).cloned().collect();
        let range: Vec<_> = self.inequality.iter().filter(|key| !in_filter(key)).cloned().collect();
        let keys = index_keys();
        let prefix = keys.get(..equality.len())?;
        if equality.is_empty() || lower_set(prefix) != lower_set(&equality) {
            return None;
        }
        let has_range = keys.len() >= equality.len() + range.len()
            && range.iter().zip(&keys[equality.len()..]).all(|(a, b)| a.eq_ignore_ascii_case(b));
        let requested_keys = prefix.iter().chain(&range).cloned().collect();
        Some((requested_keys, if has_range { Vec::new() } else { range }))
    }
}

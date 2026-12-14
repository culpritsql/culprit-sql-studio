//! Merge captured index requests and qualify their query links.
use culprit_check_kit::index_findings::{lower_set, relation_target_in, same_key_set};
use culprit_check_kit::index_remedy::IndexShape;
use culprit_model::{SqlIdent, catalog::MissingIndex, plan::PlanIndexHint, workload::QueryStat};
use std::collections::BTreeSet;

const MIN_LOOKUPS: f64 = 10.0;
const MIN_IMPACT_PERCENT: f64 = 10.0;

/// The native reader projects unsigned counters to f64. Apply the same domain on replay
/// before adding counts, so even a merge of the largest native readings stays finite.
fn native_count(value: f64) -> bool {
    (0.0..=u64::MAX as f64).contains(&value) && value.fract() == 0.0
}

/// Activity can be real even below the recommendation thresholds. Replayed
/// observations still need the same counter, cost and percentage domains as the read.
fn observed(request: &MissingIndex) -> bool {
    native_count(request.seeks)
        && native_count(request.scans)
        && request.avg_query_cost.is_finite()
        && request.avg_query_cost >= 0.0
        && (0.0..=100.0).contains(&request.avg_impact_pct)
}

pub struct Candidate {
    pub schema: String,
    pub table: String,
    pub equality: Vec<String>,
    pub inequality: Vec<String>,
    pub include: Vec<String>,
    seeks: f64,
    scans: f64,
    pub(super) weight: f64,
    pub(super) impact_pct: f64,
    query_hashes: Vec<String>,
    /// The optimizer requests merged into this candidate, its own first.
    pub(super) requests: Vec<MissingIndex>,
}

impl Candidate {
    fn qualify(m: &MissingIndex) -> Option<Self> {
        if !observed(m) {
            return None;
        }
        let lookups = m.seeks + m.scans;
        if lookups < MIN_LOOKUPS || m.avg_impact_pct < MIN_IMPACT_PERCENT {
            return None;
        }
        Some(Self {
            schema: m.schema.clone(),
            table: m.table.clone(),
            equality: m.equality.clone(),
            inequality: m.inequality.clone(),
            include: m.include.clone(),
            seeks: m.seeks,
            scans: m.scans,
            weight: m.avg_query_cost * (m.avg_impact_pct / 100.0) * lookups,
            impact_pct: m.avg_impact_pct,
            query_hashes: m.query_hashes.clone(),
            requests: vec![m.clone()],
        })
    }

    pub fn lookups(&self) -> f64 {
        self.seeks + self.scans
    }

    pub fn improvement(&self) -> f64 {
        self.impact_pct / 100.0
    }

    pub fn subject_key(&self) -> String {
        culprit_check_kit::index_columns_subject_key(&format!("{}.{}", self.schema, self.table), &self.keys())
    }

    pub fn shape(&self) -> IndexShape<'_> {
        IndexShape {
            schema: &self.schema,
            table: &self.table,
            equality: &self.equality,
            inequality: &self.inequality,
            include: &self.include,
        }
    }

    pub(super) fn activity<'a>(&'a self, requests: &'a [&'a MissingIndex]) -> impl Iterator<Item = &'a MissingIndex> {
        let same_key = requests.iter().copied().filter(move |m| {
            self.shape().targets(&m.schema, &m.table)
                && observed(m)
                && same_lookup(
                    m.equality.iter().map(String::as_str),
                    m.inequality.iter().map(String::as_str),
                    &self.equality,
                    &self.inequality,
                )
        });
        self.requests.iter().chain(same_key)
    }

    pub fn keys(&self) -> Vec<String> {
        self.shape().keys()
    }

    /// The index built for `other` (its [`Candidate::keys`], the order the DDL writes them) serves `self` as well as
    /// self's own would: it leads with self's equality columns, in any order, then self's range columns in order. Only
    /// then can self's queries seek it; an index that merely contains self's columns further along (`(CustomerId,
    /// Status)` for a request on `Status`) could only be scanned, so the two stay apart and keep their own counts.
    fn covered_by(&self, other: &Candidate) -> bool {
        let shape = self.shape();
        shape.targets(&other.schema, &other.table) && shape.matches_prefix(&other.keys())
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
    let mut all: Vec<Candidate> = requests.into_iter().filter_map(Candidate::qualify).collect();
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

/// As in index coverage, equality columns may be permuted but range order is part of the lookup.
fn same_lookup<'a>(
    equality: impl Iterator<Item = &'a str> + Clone,
    range: impl ExactSizeIterator<Item = &'a str>,
    requested_equality: &[String],
    requested_range: &[String],
) -> bool {
    range.len() == requested_range.len()
        && same_key_set(equality, requested_equality)
        && range.zip(requested_range).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

impl Candidate {
    /// Hash matches come first. Plan matches retain the original workload order
    /// and never contribute a second copy of an already matched statement.
    pub fn linked_queries<'a, P, C, V, W>(
        &self,
        database: &str,
        queries: &'a [QueryStat<P, C, V, W>],
        hints: impl Fn(usize) -> Option<&'a [PlanIndexHint]>,
    ) -> Vec<&'a QueryStat<P, C, V, W>> {
        let hashes = queries.iter().filter(|query| {
            query
                .query_hash
                .as_deref()
                .is_some_and(|hash| self.query_hashes.iter().any(|candidate| candidate.eq_ignore_ascii_case(hash)))
        });
        let plans = queries.iter().enumerate().filter_map(|(position, query)| {
            hints(position)?.iter().any(|hint| self.matches_hint(database, hint)).then_some(query)
        });
        let mut seen = BTreeSet::new();
        hashes.chain(plans).filter(|&query| seen.insert(query.id.as_str())).collect()
    }

    fn matches_hint(&self, database: &str, hint: &PlanIndexHint) -> bool {
        let Some((schema, table)) = hint.target.as_ref().and_then(|name| relation_target_in(database, name)) else {
            return false;
        };
        let same = |equality: &[String], inequality: &[String]| {
            same_lookup(
                hint.equality.iter().map(SqlIdent::as_str),
                hint.inequality.iter().map(SqlIdent::as_str),
                equality,
                inequality,
            )
        };
        self.shape().targets(schema, table)
            && (same(&self.equality, &self.inequality)
                || self.requests.iter().any(|request| same(&request.equality, &request.inequality)))
    }
}

/// Index creation requires one current table. An indexed view with the same
/// identity, conflicting rows, or an unreadable catalog cannot establish that.
pub fn permits_table_advice<'a>(
    sources: &[culprit_model::SourceOutcome],
    views: Option<&crate::catalog::indexes::MssqlIndexedViewCatalog>,
    tables: impl Iterator<Item = (&'a str, &'a str)>,
    schema: &str,
    name: &str,
) -> bool {
    use culprit_model::SourceState::{NotApplicable, Unavailable};
    let same_parent = |parent_schema: &str, parent_name: &str| {
        parent_schema.eq_ignore_ascii_case(schema) && parent_name.eq_ignore_ascii_case(name)
    };
    if sources.iter().any(|source| {
        source.source == culprit_model::coverage::sources::TABLES && matches!(source.state, Unavailable | NotApplicable)
    }) || views.is_some_and(|catalog| {
        !catalog.is_valid()
            || matches!(catalog.source.state, Unavailable | NotApplicable)
            || catalog.indexes.iter().any(|index| same_parent(&index.parent_schema, &index.parent_name))
    }) {
        return false;
    }
    tables.filter(|&(schema, name)| same_parent(schema, name)).take(2).count() == 1
}

impl Candidate {
    pub(super) fn parameterized_keys(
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

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> MissingIndex {
        MissingIndex {
            schema: "sales".into(),
            table: "invoice".into(),
            equality: vec!["tenant".into(), "status".into()],
            inequality: vec!["due".into()],
            include: vec!["amount".into()],
            seeks: 16.0,
            scans: 4.0,
            avg_query_cost: 2.0,
            avg_impact_pct: 50.0,
            last_used: None,
            query_hashes: vec!["a".into()],
        }
    }

    #[test]
    fn a_plan_hint_can_permute_equality_columns_but_must_preserve_range_order() {
        let ident = |column: &str| SqlIdent::new(column).unwrap();
        let mut request = request();
        request.inequality.push("shipped".into());
        let candidate = merge_candidates([&request]).pop().unwrap();
        let mut hint = PlanIndexHint {
            target: Some(culprit_model::PlanRelationName {
                catalog: None,
                schema: Some(ident("sales")),
                relation: ident("invoice"),
            }),
            equality: vec![ident("status"), ident("tenant")],
            inequality: vec![ident("due"), ident("shipped")],
            include: Vec::new(),
            impact_pct: 50.0,
        };
        assert!(candidate.matches_hint("billing", &hint));
        hint.inequality.reverse();
        assert!(!candidate.matches_hint("billing", &hint));
    }

    #[test]
    fn unreadable_source_overrides_an_apparently_matching_table() {
        use culprit_model::{SourceId, SourceOutcome, SourceState};
        let permits = |sources: &[SourceOutcome]| {
            permits_table_advice(sources, None, [("Shop", "Orders")].into_iter(), "shop", "orders")
        };
        assert!(permits(&[]));
        for state in [SourceState::Unavailable, SourceState::NotApplicable] {
            let tables = SourceOutcome {
                source: SourceId::parse(culprit_model::coverage::sources::TABLES).unwrap(),
                state,
                reason: None,
            };
            assert!(!permits(&[tables]));
        }
    }

    #[test]
    fn optimizer_lookups_reject_impossible_counters_before_merging() {
        let valid = request();
        for (seeks, scans) in [(f64::MAX, f64::MAX), (f64::MAX, 10.0), (12.0, -1.0), (0.5, 10.0)] {
            let invalid = MissingIndex { seeks, scans, ..request() };
            let merged = merge_candidates([&valid, &invalid]);
            assert_eq!(merged.len(), 1);
            let accepted = &merged[0];
            assert_eq!(accepted.requests.len(), 1, "{seeks} seeks and {scans} scans");
            assert_eq!((accepted.seeks, accepted.scans), (valid.seeks, valid.scans));
        }
    }

    #[test]
    fn optimizer_admission_includes_the_thresholds_and_stays_within_native_percentages() {
        let minimum = MissingIndex { seeks: 6.0, scans: 4.0, avg_impact_pct: 10.0, ..request() };
        let maximum = MissingIndex { avg_impact_pct: 100.0, ..request() };
        let quiet = MissingIndex { scans: 3.0, ..minimum.clone() };
        let small = MissingIndex { avg_impact_pct: 9.99, ..request() };
        let impossible = MissingIndex { avg_impact_pct: 101.0, ..request() };
        let negative_cost = MissingIndex { avg_query_cost: -1.0, ..request() };
        let merged = merge_candidates([&minimum, &maximum, &quiet, &small, &impossible, &negative_cost]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].requests.len(), 2);
        assert_eq!(merged[0].impact_pct, 100.0);
        assert_eq!(merged[0].lookups(), 30.0);
    }

    #[test]
    fn maximum_native_counters_remain_finite_even_when_several_requests_merge() {
        let max = u64::MAX as f64;
        let request = MissingIndex { seeks: max, scans: max, ..request() };
        let merged = merge_candidates([&request, &request]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].requests.len(), 2);
        let lookups = merged[0].lookups();
        assert!(lookups.is_finite());
        assert_eq!(lookups, max * 4.0);
    }

    #[test]
    fn a_small_table_needs_measured_demand_before_counter_based_advice() {
        use crate::optimizer_index_check::assessment::Assessment;
        use culprit_model::workload::Workload;

        let request = MissingIndex { seeks: 999.0, scans: 1.0, avg_impact_pct: 70.0, ..request() };
        let candidate = Candidate::qualify(&request).unwrap();
        let assess = |hours| Assessment::measure(&candidate, None::<&Workload>, &[], hours, None);
        let small = Some(culprit_model::plan::SCAN_ROWS - 1.0);
        assert!(!assess(None).permits_advice(small, None));
        assert!(!assess(Some(0.5)).permits_advice(small, None));
        assert!(!assess(Some(48.0)).permits_advice(small, None));
        assert!(assess(Some(24.0)).permits_advice(small, None));
        assert!(assess(None).permits_advice(Some(culprit_model::plan::SCAN_ROWS), None));
        assert!(assess(None).permits_advice(None, None));
    }

    #[test]
    fn merging_by_shape_preserves_the_optimizer_sources_and_workload_weight() {
        let request = request();
        let other = MissingIndex {
            equality: vec!["status".into(), "tenant".into()],
            include: vec!["tax".into()],
            avg_impact_pct: 25.0,
            query_hashes: vec!["b".into()],
            ..request.clone()
        };
        let candidates = merge_candidates([&request, &other]);
        assert_eq!(candidates.len(), 1);
        let merged = &candidates[0];
        assert_eq!(merged.keys(), ["tenant", "status", "due"]);
        assert_eq!(merged.include, ["amount", "tax"]);
        assert_eq!((merged.seeks, merged.scans, merged.impact_pct, merged.weight), (32.0, 8.0, 50.0, 30.0));
        assert_eq!(merged.query_hashes, ["a", "b"]);
        assert_eq!(serde_json::to_value(&merged.requests).unwrap(), serde_json::to_value([request, other]).unwrap());
    }
}

//! The `overlapping-index` check: Two indexes that lead with the same column where one is barely read and the other holds all its key columns: queries that use the first can seek the second and filter the rest there.

use super::*;
use crate::analysis::checks::indexes::diagnosis::{
    IndexCase, IndexDecision, IndexMetric, index_diagnosis, index_subject_key, legacy_finding, set_label,
};
use crate::analysis::checks::indexes::wording::CounterPeriod;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{Applicability, CheckDecl, Decision, ScoreBasis, Words};
use culprit_model::t;

pub fn overlapping_index_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    declaration().info(
        roster.engines(),
        t!("check.overlapping_index.info.title"),
        t!("check.overlapping_index.info.description"),
    )
}

check!(
    OverlappingIndexCheck: overlapping_index_info, select = roster,
    decide = overlapping_indexes, policy = admitted,
    render = overlapping_index_finding,
    case<'s> = OverlappingIndex<'s>,
    evidence = &[Evidence::IndexCatalog, Evidence::IndexHistory],
);

/// Indexes that compete for the same leading column, as (rarely read, well used). The well-used one must hold every key
/// column of the other as a key of its own: sharing only the first column says nothing when that column isn't
/// selective (a tenant id in a multi-tenant schema leads almost every index, and one tenant can be most rows), and an
/// included column is no part of the index's search (PostgreSQL may check it only on the table's row). It must hold every
/// row the other does, so no filter, and it must not be the clustered index (InnoDB's PRIMARY too): seeking that reads
/// whole rows, which is what the narrow index spares its queries.
pub(crate) fn overlapping_pairs_in(snapshot: &Snapshot, access: crate::EngineAccess) -> Vec<(&IndexStat, &IndexStat)> {
    overlapping_pairs_with(snapshot, access.profile(), || {
        crate::analysis::indexes::redundant_indexes_in(snapshot, access)
    })
}

fn overlapping_pairs_with<'s>(
    snapshot: &'s Snapshot,
    profile: &crate::Profile,
    redundant_indexes: impl FnOnce() -> Vec<(&'s IndexStat, &'s IndexStat)>,
) -> Vec<(&'s IndexStat, &'s IndexStat)> {
    // "Barely read" is a claim about a week of counters, the same as "unused": under it, reads say nothing yet.
    if !crate::analysis::indexes::index_usage_covers_all_read_members(snapshot)
        || !crate::analysis::indexes::watched_long_enough_in(snapshot, profile)
    {
        return Vec::new();
    }
    // By table and name: MySQL and SQL Server index names are unique only within a table.
    let redundant: Vec<(&str, &str, &str)> =
        redundant_indexes().iter().map(|(a, _)| (a.schema.as_str(), a.table.as_str(), a.name.as_str())).collect();
    let mut out: Vec<(&IndexStat, &IndexStat)> = Vec::new();
    for a in &snapshot.indexes {
        let plain = |i: &IndexStat| {
            !i.is_primary_key
                && !i.is_unique
                && !i.is_clustered
                && !i.is_disabled
                && i.filter.is_none()
                && !crate::analysis::indexes::is_partition_copy(i)
        };
        // Rarely read says nothing about an index that may have been created this week.
        if !plain(a)
            || redundant.contains(&(a.schema.as_str(), a.table.as_str(), a.name.as_str()))
            || crate::analysis::indexes::is_unused_in(snapshot, a, profile)
            || too_new(snapshot, a)
            || a.columns.is_empty()
        {
            continue;
        }
        let Some(reads) = a.reads else { continue };
        let lead = a.key_names()[0].to_ascii_lowercase();
        let better = snapshot
            .indexes_on(&a.schema, &a.table)
            .filter(|b| {
                b.name != a.name
                    && !b.is_disabled
                    && !b.is_clustered
                    && b.same_filter(a)
                    && b.kind == a.kind
                    && a.same_sharding(b)
                    && !same_keys(a, b)
            })
            .filter(|b| b.key_names().first().is_some_and(|k| k.eq_ignore_ascii_case(&lead)))
            .filter(|b| {
                let held = b.key_names();
                a.key_names().iter().all(|k| held.iter().any(|h| h.eq_ignore_ascii_case(k)))
            })
            .filter(|b| b.reads.is_some_and(|r| r >= 1000.0 && reads * 100.0 <= r))
            .max_by(|x, y| x.reads.unwrap_or(0.0).total_cmp(&y.reads.unwrap_or(0.0)));
        if let Some(b) = better
            && !out.iter().any(|(x, _)| x.name == a.name)
        {
            out.push((a, b));
        }
    }
    out
}

/// An index barely read next to a better-used one that leads with the same column ([`overlapping_pairs`]), and what its
/// finding concludes.
pub struct OverlappingIndex<'s> {
    period: CounterPeriod,
    cleanup: IndexCleanup,
    /// The index barely read.
    index: &'s IndexStat,
    /// The index that leads with the same column and holds all its keys.
    wider: &'s IndexStat,
    /// Their first key.
    lead: &'s str,
    reads: f64,
    wider_reads: f64,
    size: f64,
    /// The foreign key the barely-read index also supports.
    foreign_key: Option<&'s crate::ForeignKey>,
    severity: Severity,
    score: f64,
    confidence: Confidence,
}

fn overlapping_indexes(snapshot: &Snapshot, engine: crate::EngineAccess) -> Vec<OverlappingIndex<'_>> {
    overlapping_pairs_in(snapshot, engine)
        .into_iter()
        .map(|(index, wider)| {
            let size = index.size_bytes.unwrap_or(0.0);
            let severity = Severity::Low;
            OverlappingIndex {
                period: CounterPeriod::from_snapshot(snapshot, engine),
                cleanup: cleanup_sql(snapshot, index, engine),
                index,
                wider,
                lead: index.key_names()[0],
                reads: index.reads.unwrap_or(0.0),
                wider_reads: wider.reads.unwrap_or(0.0),
                size,
                foreign_key: backs_foreign_key(snapshot, index),
                severity,
                score: base_score(severity) + (size / (1024.0 * 1024.0 * 1024.0)).min(6.0),
                confidence: Confidence::Low,
            }
        })
        .collect()
}

fn declaration() -> CheckDecl {
    let mut declaration = CheckDecl::new(
        culprit_model::CheckId::parse("overlapping-index").expect("literal check id"),
        Category::Indexes,
    );
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().index_usage_or_filtered);
    declaration.index_advice = Some(crate::IndexAdviceRole::Cleanup);
    declaration.capabilities = &[Capability::IndexUsage];
    declaration.requires = &[
        culprit_check_kit::evidence::Requirement::Observed(
            crate::analysis::checks::indexes::diagnosis::has_index_catalog,
        ),
        culprit_check_kit::evidence::Requirement::Observed(
            crate::analysis::checks::indexes::diagnosis::has_index_history,
        ),
    ];
    declaration
}

index_diagnosis!(
    OverlappingIndexDiagnosis,
    OverlappingIndex,
    declaration,
    overlapping_indexes,
    overlapping_index_finding_decision,
    word_overlapping,
    admitted
);

pub(crate) fn overlapping_index_finding_id(index: &IndexStat) -> Option<crate::FindingId> {
    crate::FindingId::new(&declaration().id, &index_subject_key(index)).ok()
}

fn overlapping_index_finding(snapshot: &Snapshot, case: OverlappingIndex<'_>) -> Finding {
    legacy_finding(&declaration(), overlapping_index_finding_decision(snapshot, case), word_overlapping)
}

fn overlapping_index_finding_decision<'s>(
    _snapshot: &'s Snapshot,
    o: OverlappingIndex<'s>,
) -> Decision<IndexCase<OverlappingIndex<'s>>> {
    let (a, b) = (o.index, o.wider);
    let table_name = format!("{}.{}", a.schema, a.table);
    let index_name = index_subject_key(a);
    let mut decision = IndexDecision::new(&index_name, subject(SubjectKind::Index, &index_name));
    decision.severity = o.severity;
    decision.confidence = o.confidence;
    decision.evidence.impact.score = ScoreBasis::Explicit(o.score);
    decision.metrics.push(IndexMetric::unkeyed(
        crate::message!("common.metric.reads_of", index = &a.name),
        o.reads,
        Unit::Count,
    ));
    decision.metrics.push(IndexMetric::unkeyed(
        crate::message!("common.metric.reads_of", index = &b.name),
        o.wider_reads,
        Unit::Count,
    ));
    decision.metrics.push(IndexMetric::said(crate::key!("common.metric.size"), o.size, Unit::Bytes));
    decision.facts.table = Some(table_name.clone());
    decision.facts.catalog_refs = vec![
        crate::CatalogObjectRef::Index { schema: a.schema.clone(), table: a.table.clone(), index: a.name.clone() },
        crate::CatalogObjectRef::Index { schema: b.schema.clone(), table: b.table.clone(), index: b.name.clone() },
        crate::CatalogObjectRef::Table { schema: a.schema.clone(), table: a.table.clone() },
    ];
    if let Some(fk) = o.foreign_key {
        decision.facts.catalog_refs.push(crate::CatalogObjectRef::ForeignKey {
            schema: fk.schema.clone(),
            table: fk.table.clone(),
            name: fk.name.clone(),
        });
    }
    decision.facts.fix_kind = Some(o.cleanup.role);
    decision.finish(o)
}

fn word_overlapping(o: &OverlappingIndex<'_>) -> Words {
    let (a, b) = (o.index, o.wider);
    let table_name = format!("{}.{}", a.schema, a.table);
    let mut words = Words {
        title: t!("check.overlapping_index.title", index = &a.name, wider = &b.name, lead = o.lead),
        ..Words::default()
    };
    words.summary = [
        t!(
            "check.overlapping_index.summary.keys",
            index = &a.name,
            keys = a.columns.join(", "),
            wider = &b.name,
            wider_keys = b.columns.join(", "),
            lead = o.lead,
            table = &table_name
        ),
        t!(
            "check.overlapping_index.summary.reads",
            index = &a.name,
            n = o.reads,
            reads = format::count(o.reads),
            since = o.period.say(),
            wider = &b.name,
            wider_n = o.wider_reads,
            wider_reads = format::count(o.wider_reads)
        ),
        t!("check.overlapping_index.summary.seek", lead = o.lead, table = &table_name),
    ]
    .join(" ");
    set_label(&mut words, t!("check.overlapping_index.impact", size = format::bytes(o.size)));
    words.fix = Some(Fix {
        summary: t!("check.overlapping_index.fix", index = &a.name, wider = &b.name),
        sql: Some(o.cleanup.sql.clone()),
        cost: Some(t!("check.overlapping_index.fix_cost", size = format::bytes(o.size))),
    });
    words.verify = vec![t!(
        "check.overlapping_index.verify",
        index = &a.name,
        table = &a.table,
        wider = &b.name,
        reads = format::count(o.reads)
    )];
    words.caveats.push(t!("check.overlapping_index.caveat.covers", index = &a.name, wider = &b.name));
    if let Some(fk) = o.foreign_key {
        words.caveats.push(t!("check.overlapping_index.caveat.foreign_key", index = &a.name, foreign_key = &fk.name));
    }
    words
}

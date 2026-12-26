use super::*;
use culprit_check_kit::evidence::requirements::Requirement;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::DuplicateIndex,
        Category::Indexes,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::IndexCatalog],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.duplicate_index.info.title"),
            description: culprit_model::t!("check.duplicate_index.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.index_advice = Some(culprit_model::finding::IndexAdviceRole::Cleanup);
    declaration.capabilities = &[Capability::TableStats];
    declaration
});

pub struct DuplicateIndex<'s> {
    removal: IndexRemoval,
    /// The index to drop.
    index: &'s IndexStat,
    /// The index that serves its queries, and stays.
    keeper: &'s IndexStat,
    /// The same keys as the keeper's, rather than a leading part of them.
    exact: bool,
    /// None if nobody knows it.
    size: Option<f64>,
    /// Its reads, once the usage counters have counted a week, with the days they counted.
    reads: Option<(f64, Option<f64>)>,
    severity: Severity,
    score: f64,
    confidence: Confidence,
}

impl<'s> DuplicateIndex<'s> {
    pub(super) fn new(
        index: &'s IndexStat,
        keeper: &'s IndexStat,
        exact: bool,
        removal: IndexRemoval,
        usage: Usage,
    ) -> Self {
        let size = index.size_bytes.unwrap_or(0.0);
        let severity = if size >= 512.0 * 1024.0 * 1024.0 { Severity::Medium } else { Severity::Low };
        Self {
            removal,
            index,
            keeper,
            exact,
            size: index.size_bytes,
            reads: index.reads.filter(|_| usage.covers_week()).map(|r| (r, usage.watched_days)),
            severity,
            score: severity_score(severity) + (size / (1024.0 * 1024.0 * 1024.0)).min(8.0),
            confidence: if exact { Confidence::High } else { Confidence::Medium },
        }
    }
}

pub(super) fn decide<'s>(d: DuplicateIndex<'s>) -> Decision<IndexCase<DuplicateIndex<'s>>> {
    let (a, b) = (d.index, d.keeper);
    let table_name = format!("{}.{}", a.schema, a.table);
    let index_name = index_subject_key(a);
    let mut decision = IndexDecision::new(&index_name, subject(SubjectKind::Index, &index_name));
    decision.severity = d.severity;
    decision.confidence = d.confidence;
    decision.evidence.impact.score = ScoreBasis::Explicit(d.score);
    decision.metrics.extend(IndexMetric::size(d.size));
    if let Some((reads, days)) = d.reads {
        decision.metrics.push(IndexMetric::unkeyed(
            message!("common.metric.reads_of", index = &a.name),
            reads,
            Unit::Count,
        ));
        if let Some(days) = days {
            decision.metrics.push(IndexMetric::said(key!("common.metric.counting_for"), days, Unit::Days));
        }
    }
    decision.facts.table = Some(table_name.clone());
    decision.facts.catalog_refs = vec![
        CatalogObjectRef::Index { schema: a.schema.clone(), table: a.table.clone(), index: a.name.clone() },
        CatalogObjectRef::Index { schema: b.schema.clone(), table: b.table.clone(), index: b.name.clone() },
        CatalogObjectRef::Table { schema: a.schema.clone(), table: a.table.clone() },
    ];
    decision.facts.advice.disappears_after_rescan = true;
    decision.facts.fix_kind = d.removal.sql.as_ref().map(|_| FixActionKind::DropIndex);
    decision.finish(d)
}

pub(super) fn word_duplicate(d: &DuplicateIndex<'_>) -> Words {
    let (a, b) = (d.index, d.keeper);
    let table_name = format!("{}.{}", a.schema, a.table);
    let mut words = Words {
        title: if d.exact {
            t!("check.duplicate_index.title.same_keys", index = &a.name, keeper = &b.name, table = &a.table)
        } else {
            t!("check.duplicate_index.title.covered", index = &a.name, keeper = &b.name, table = &a.table)
        },
        ..Words::default()
    };
    words.summary = [
        t!(
            "check.duplicate_index.summary.keys",
            index = &a.name,
            keys = a.columns.join(", "),
            keeper = &b.name,
            keeper_keys = b.columns.join(", ")
        ),
        if d.exact {
            t!("check.duplicate_index.summary.same_keys")
        } else {
            t!("check.duplicate_index.summary.covered", index = &a.name, keeper = &b.name)
        },
        t!("check.duplicate_index.summary.upkeep", table = &table_name),
    ]
    .join(" ");
    let size = d.size.map(format::bytes);
    let label = size.as_ref().map(|size| t!("check.duplicate_index.impact", size = size));
    set_label(&mut words, label.unwrap_or_else(|| t!("check.duplicate_index.impact.unsized")));
    words.fix = Some(Fix {
        summary: d.removal.advise(t!("check.duplicate_index.fix", index = &a.name, keeper = &b.name)),
        sql: d.removal.sql.clone().map(Into::into),
        cost: Some(
            size.map_or_else(|| cheaper_writes(&table_name), |size| t!("check.duplicate_index.fix_cost", size = size)),
        ),
    });
    words.verify = vec![
        t!("check.duplicate_index.verify.gone", index = &a.name, keeper = &b.name),
        t!("check.duplicate_index.verify.timing", table = &table_name),
    ];
    if !d.exact {
        words.caveats.push(t!("check.duplicate_index.caveat.narrower", index = &a.name));
    }
    words
}

use super::*;
use culprit_check_kit::evidence::requirements::Requirement;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::OverlappingIndex,
        Category::Indexes,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::IndexCatalog, Requirement::IndexHistory],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.overlapping_index.info.title"),
            description: culprit_model::t!("check.overlapping_index.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.index_advice = Some(culprit_model::finding::IndexAdviceRole::Cleanup);
    declaration.capabilities = &[Capability::IndexUsage];
    declaration
});

pub struct OverlappingIndex<'s> {
    usage: Usage,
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
    /// None if nobody knows it.
    size: Option<f64>,
    /// The foreign key the barely-read index also supports.
    foreign_key: Option<&'s ForeignKey>,
    severity: Severity,
    score: f64,
    confidence: Confidence,
}

impl<'s> OverlappingIndex<'s> {
    pub(super) fn new(
        index: &'s IndexStat,
        wider: &'s IndexStat,
        foreign_key: Option<&'s ForeignKey>,
        usage: Usage,
        period: CounterPeriod,
        cleanup: IndexCleanup,
    ) -> Self {
        let size = index.size_bytes.unwrap_or(0.0);
        let severity = Severity::Low;
        Self {
            usage,
            period,
            cleanup,
            index,
            wider,
            lead: index.key_names()[0],
            reads: index.reads.unwrap_or(0.0),
            wider_reads: wider.reads.unwrap_or(0.0),
            size: index.size_bytes,
            foreign_key,
            severity,
            score: severity_score(severity) + (size / (1024.0 * 1024.0 * 1024.0)).min(6.0),
            confidence: Confidence::Low,
        }
    }
}

pub(super) fn decide<'s>(o: OverlappingIndex<'s>) -> Decision<IndexCase<OverlappingIndex<'s>>> {
    let (a, b) = (o.index, o.wider);
    let table_name = format!("{}.{}", a.schema, a.table);
    let index_name = index_subject_key(a);
    let mut decision = IndexDecision::new(&index_name, subject(SubjectKind::Index, &index_name));
    decision.severity = o.severity;
    decision.confidence = o.confidence;
    decision.evidence.impact.score = ScoreBasis::Explicit(o.score);
    decision.metrics.push(IndexMetric::unkeyed(
        message!("common.metric.reads_of", index = &a.name),
        o.reads,
        Unit::Count,
    ));
    decision.metrics.push(IndexMetric::unkeyed(
        message!("common.metric.reads_of", index = &b.name),
        o.wider_reads,
        Unit::Count,
    ));
    decision.metrics.extend(IndexMetric::size(o.size));
    decision.facts.table = Some(table_name.clone());
    decision.facts.catalog_refs = vec![
        CatalogObjectRef::Index { schema: a.schema.clone(), table: a.table.clone(), index: a.name.clone() },
        CatalogObjectRef::Index { schema: b.schema.clone(), table: b.table.clone(), index: b.name.clone() },
        CatalogObjectRef::Table { schema: a.schema.clone(), table: a.table.clone() },
    ];
    if let Some(fk) = o.foreign_key {
        decision.facts.catalog_refs.push(CatalogObjectRef::ForeignKey {
            schema: fk.schema.clone(),
            table: fk.table.clone(),
            name: fk.name.clone(),
        });
    }
    decision.facts.fix_kind = o.cleanup.removal.sql.as_ref().map(|_| o.cleanup.role);
    decision.finish(o)
}

pub(super) fn word_overlapping(o: &OverlappingIndex<'_>) -> Words {
    let (a, b) = (o.index, o.wider);
    let table_name = format!("{}.{}", a.schema, a.table);
    let mut words = Words {
        title: t!(
            "check.overlapping_index.title",
            index = &a.name,
            scope = o.usage.place(),
            wider = &b.name,
            lead = o.lead
        ),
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
            since = o.usage.say(&o.period.say()),
            wider = &b.name,
            wider_n = o.wider_reads,
            wider_reads = format::count(o.wider_reads)
        ),
        t!("check.overlapping_index.summary.seek", lead = o.lead, table = &table_name),
    ]
    .into_iter()
    .chain(o.usage.elsewhere(1))
    .collect::<Vec<_>>()
    .join(" ");
    let size = o.size.map(format::bytes);
    let label = size.as_ref().map(|size| t!("check.overlapping_index.impact", size = size));
    set_label(&mut words, label.unwrap_or_else(|| t!("check.overlapping_index.impact.unsized")));
    words.fix =
        Some(Fix {
            summary: o.cleanup.removal.advise(t!("check.overlapping_index.fix", index = &a.name, wider = &b.name)),
            sql: o.cleanup.removal.sql.clone().map(Into::into),
            cost: Some(size.map_or_else(
                || cheaper_writes(&table_name),
                |size| t!("check.overlapping_index.fix_cost", size = size),
            )),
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

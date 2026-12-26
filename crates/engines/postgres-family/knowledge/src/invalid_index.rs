//! A failed concurrent index build leaves an invalid index with its own maintenance evidence.
//!
//! Until the build ends, a running one looks the same. So an index whose build nobody could see gets no statement that
//! drops it.
use culprit_check_kit::index_findings::{
    IndexCase, IndexDecision, IndexMetric,
    links::{index_subject_key, invalid_subject_key},
};
use culprit_check_kit::{
    CheckDecl, Contributed, Decision, Diagnosis, Scan, ScoreBasis, Verdict, Wording, Words, severity_score,
};
use culprit_model::catalog::IndexStat;
use culprit_model::finding::{CatalogObjectRef, Confidence, FixActionKind, Subject, SubjectKind};
use culprit_model::{
    EngineOwners, EngineRefusal, Fix, IndexState, Result, Severity, SnapshotBase, Unit, format, key, t,
};

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct InvalidIndexFacts {
    pub catalog_available: bool,
    pub watched_a_week: bool,
    pub rate_days: Option<f64>,
    pub covered_or_rebuilt: Vec<usize>,
}

pub struct InvalidIndexCheck<'a> {
    base: &'a SnapshotBase,
    facts: Contributed<InvalidIndexFacts>,
    declaration: &'static CheckDecl,
}

impl<'a> InvalidIndexCheck<'a> {
    pub fn bind(
        base: &'a SnapshotBase,
        facts: Contributed<InvalidIndexFacts>,
        declaration: &'static CheckDecl,
    ) -> Self {
        Self { base, facts, declaration }
    }
}

impl<'a> Diagnosis for InvalidIndexCheck<'a> {
    type Case<'s> = IndexCase<InvalidIndex<'a>>;

    fn declaration(&self) -> &CheckDecl {
        self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        if !std::ptr::eq(scan.base(), self.base) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let facts = scan.contribution(&self.facts)?;
        let profile = scan.engine().spec();
        let fields = self.base.fields();
        let Ok(policy) = profile.server_policy(&fields.server) else {
            return Err(EngineRefusal::InvalidSource.into());
        };
        if profile.inactive_index_state(policy) != IndexState::Invalid {
            return Err(EngineRefusal::InvalidSource.into());
        }
        if !facts.catalog_available || !facts.watched_a_week {
            return Ok(Vec::new());
        }
        Ok(fields
            .indexes
            .iter()
            .enumerate()
            .filter(|(pos, i)| {
                i.is_disabled
                    && !i.is_primary_key
                    && i.partition_of.is_none()
                    && self.base.table_match(Some(&i.schema), &i.table)
                        != Some(culprit_model::catalog::TableMatch::Ambiguous)
                    && !facts.covered_or_rebuilt.contains(pos)
            })
            .map(|(_, i)| {
                let size = i.size_bytes.unwrap_or(0.0);
                let table = self.base.table(&i.schema, &i.table);
                let writes = i.writes.or_else(|| table.and_then(culprit_check_kit::index_findings::table_row_writes));
                let writes_a_day = writes.zip(facts.rate_days).map(|(writes, days)| writes / days);
                let maintained = i.maintained != Some(false);
                let severity = if maintained
                    && (size >= 1024.0 * 1024.0 * 1024.0 || writes_a_day.is_some_and(|w| w >= 100_000.0))
                {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                let kind = table.and_then(|table| table.kind.as_deref());
                let left = !i.may_be_building();
                let drop = || profile.table_dialect(kind).drop_index_advice(&i.schema, &i.table, &i.name);
                let value = InvalidIndex {
                    drop_sql: left.then(drop).flatten(),
                    index: i,
                    size,
                    writes,
                    maintained,
                    severity,
                    confidence: if left { Confidence::High } else { Confidence::Medium },
                    score: severity_score(severity) + (size / (1024.0 * 1024.0 * 1024.0)).min(10.0),
                };
                invalid_decision(&value).finish(value)
            })
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        case.verdict
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        case.words(word_invalid)
    }
}

culprit_check_kit::diagnose!(InvalidIndexCheck<'_>);

fn subject(kind: SubjectKind, name: &str) -> Subject {
    Subject { kind, name: name.to_owned() }
}

fn set_label(words: &mut Words, label: String) {
    words.impact_label = label;
    words.impact_label_key.clear();
}

/// A PostgreSQL index left invalid by an unfinished concurrent build, that nothing else accounts for.
pub struct InvalidIndex<'s> {
    drop_sql: Option<culprit_model::AdviceSql>,
    index: &'s IndexStat,
    size: f64,
    /// The table's writes since the counters started.
    writes: Option<f64>,
    /// Writes still update it.
    maintained: bool,
    severity: Severity,
    score: f64,
    confidence: Confidence,
}

fn invalid_decision(v: &InvalidIndex<'_>) -> IndexDecision {
    let i = v.index;
    let table_name = format!("{}.{}", i.schema, i.table);
    let index_name = index_subject_key(i);
    let mut decision = IndexDecision::new(invalid_subject_key(&index_name), subject(SubjectKind::Index, &index_name));
    decision.facts.table = Some(table_name.clone());
    decision.facts.catalog_refs = vec![
        CatalogObjectRef::Index { schema: i.schema.clone(), table: i.table.clone(), index: i.name.clone() },
        CatalogObjectRef::Table { schema: i.schema.clone(), table: i.table.clone() },
    ];
    decision.severity = v.severity;
    decision.confidence = v.confidence;
    decision.evidence.impact.score = ScoreBasis::Explicit(v.score);
    if v.size > 0.0 {
        decision.metrics.push(IndexMetric::said(key!("common.metric.size"), v.size, Unit::Bytes));
    }
    if let Some(w) = v.writes {
        decision.metrics.push(IndexMetric::said(key!("check.unused_index.metric.table_writes"), w, Unit::Count));
    }
    decision.facts.fix_kind = v.drop_sql.as_ref().map(|_| FixActionKind::DropIndex);
    decision
}

fn word_invalid(v: &InvalidIndex<'_>) -> Words {
    let i = v.index;
    let table_name = format!("{}.{}", i.schema, i.table);
    let size = format::bytes(v.size);
    let unseen = i.may_be_building();
    let title = if unseen {
        t!("check.invalid_index.unseen.title", index = &i.name, table = &i.table)
    } else {
        t!("check.unused_index.title.invalid", index = &i.name, table = &i.table)
    };
    let mut words = Words { title, ..Words::default() };
    words.summary = [
        if unseen {
            t!("check.invalid_index.unseen.summary", index = &i.name)
        } else {
            t!("check.unused_index.summary.invalid", index = &i.name)
        },
        t!(
            "check.unused_index.summary.invalid_never_read",
            maintained = if v.maintained { "yes" } else { "no" },
            table = &table_name,
            sized = if v.size > 0.0 { "yes" } else { "no" },
            size = &size
        ),
    ]
    .join(" ");
    set_label(
        &mut words,
        if v.size > 0.0 {
            t!("check.unused_index.impact.invalid", size = &size)
        } else {
            t!("check.unused_index.impact.invalid_unsized")
        },
    );
    words.fix = Some(Fix {
        summary: if unseen {
            t!("check.invalid_index.unseen.fix", index = &i.name)
        } else {
            t!("check.unused_index.fix.invalid", table = &table_name)
        },
        sql: v.drop_sql.clone().map(Into::into),
        cost: (v.size > 0.0 && !unseen).then(|| t!("check.unused_index.fix_cost", size = &size, table = &table_name)),
    });
    words.verify = vec![t!("check.unused_index.verify.invalid", index = &i.name, table = &table_name)];
    if let Some(defs) = i.definition.as_deref().map(|definition| format!("{definition};")) {
        words.caveats.push(t!("check.unused_index.caveat.definition", definition = defs));
    }
    words
}

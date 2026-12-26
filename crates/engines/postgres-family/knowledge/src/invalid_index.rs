//! A failed concurrent index build leaves an invalid index with its own maintenance evidence.
//!
//! Until the build ends, a running one looks the same. So an index whose build nobody could see gets no statement that
//! drops it.
//!
//! The index of a partitioned table is invalid, too, until every partition has its part. Then nothing has failed, and a
//! drop would take the parts that exist with it. If only a foreign table lacks one, nobody can change that, and queries
//! use the others: no finding. If nobody read what it lacks, that is all that can be said, and still nothing drops it.
//!
//! What a build leaves behind is told only after a week, because it shows best in what the writes cost. An index that
//! some partitions lack is told by the first scan: the server itself says so, and queries miss it there already.
use culprit_check_kit::index_findings::{
    IndexCase, IndexDecision, IndexMetric, IndexRemoval,
    links::{index_subject_key, invalid_subject_key},
};
use culprit_check_kit::own_checks::{IndexUse, OwnChecks, OwnEvidence};
use culprit_check_kit::{
    Check, CheckDecl, Contributed, Decision, Diagnosis, Scan, ScoreBasis, Verdict, Wording, Words, first_few,
    severity_score,
};
use culprit_model::catalog::IndexStat;
use culprit_model::finding::{CatalogObjectRef, Confidence, FixActionKind, Subject, SubjectKind};
use culprit_model::{
    EngineRefusal, Fix, IndexState, MissingIndexParts, Result, Severity, SnapshotBase, Unit, format, key, t,
};

/// The family's part of the check for unused indexes. `None` on a server that has no invalid indexes.
pub fn beside_unused<'s, Own: OwnChecks>(
    shared: &'static CheckDecl,
    evidence: &dyn OwnEvidence<'s, Own>,
) -> Result<Option<Box<dyn Check + 's>>> {
    let scan = evidence.scan();
    let profile = scan.engine().spec();
    let policy = profile.server_policy(&scan.base().fields().server);
    if !policy.is_ok_and(|policy| profile.inactive_index_state(policy) == IndexState::Invalid) {
        return Ok(None);
    }
    let known = Contributed::new(evidence.origin(), evidence.index_use()?);
    Ok(Some(Box::new(InvalidIndexCheck::bind(scan.base(), known, shared))))
}

pub struct InvalidIndexCheck<'a> {
    base: &'a SnapshotBase,
    facts: Contributed<IndexUse>,
    declaration: &'static CheckDecl,
}

impl<'a> InvalidIndexCheck<'a> {
    pub fn bind(base: &'a SnapshotBase, facts: Contributed<IndexUse>, declaration: &'static CheckDecl) -> Self {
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
        if !facts.catalog_available {
            return Ok(Vec::new());
        }
        Ok(fields
            .indexes
            .iter()
            .enumerate()
            .filter(|(pos, i)| {
                let incomplete = i.state == Some(IndexState::Incomplete);
                i.is_disabled
                    && (facts.watched_a_week || lacks_parts(i))
                    // Only the server itself takes a finished key out of use. One that isn't complete checks nothing yet.
                    && (incomplete || !i.is_primary_key)
                    && !i.missing_parts.as_ref().is_some_and(MissingIndexParts::has_all_it_can)
                    && i.partition_of.is_none()
                    && self.base.table_match(Some(&i.schema), &i.table)
                        != Some(culprit_model::catalog::TableMatch::Ambiguous)
                    && !facts.covered_or_rebuilt.contains(pos)
            })
            .map(|(_, i)| {
                let size = i.size_bytes.unwrap_or(0.0);
                let table = self.base.table(&i.schema, &i.table);
                let writes = i.writes.or_else(|| table.and_then(culprit_check_kit::index_findings::table_row_writes));
                let days = facts.reading.of_table(table, fields.taken_at.as_str()).days;
                let writes_a_day = writes.zip(days).map(|(writes, days)| writes / days);
                let maintained = i.maintained != Some(false);
                let kind = table.and_then(|table| table.kind.as_deref());
                let way = match i.state {
                    Some(IndexState::Incomplete) if lacks_parts(i) => Way::Finish,
                    Some(IndexState::Incomplete) => Way::Untold,
                    _ if i.is_unfinished() => Way::Look,
                    _ => Way::Drop(IndexRemoval::drop_in(kind, &i.schema, &i.table, &i.name, profile)),
                };
                let severity = if maintained
                    && !matches!(way, Way::Untold)
                    && (size >= 1024.0 * 1024.0 * 1024.0 || writes_a_day.is_some_and(|w| w >= 100_000.0))
                {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                let unsure = matches!(way, Way::Look | Way::Untold);
                let value = InvalidIndex {
                    index: i,
                    size,
                    writes,
                    maintained,
                    severity,
                    confidence: if unsure { Confidence::Medium } else { Confidence::High },
                    way,
                    score: severity_score(severity) + (size / (1024.0 * 1024.0 * 1024.0)).min(10.0),
                };
                invalid_decision(&value).finish(value)
            })
            .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        case.verdict
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        case.words(|value| word_invalid(value, wording))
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

/// The server says which partitions of its table have no part of it.
fn lacks_parts(index: &IndexStat) -> bool {
    let is_told = |missing: &MissingIndexParts| missing.count > 0 || missing.attach_again.is_some();
    index.state == Some(IndexState::Incomplete) && index.missing_parts.as_ref().is_some_and(is_told)
}

/// What is to be done with an invalid index.
enum Way {
    /// A failed build left it behind.
    Drop(IndexRemoval),
    /// Its build may still run where nobody could see it.
    Look,
    /// Partitions of its table have no part of it yet.
    Finish,
    /// Partitions of its table can lack their part of it, and nobody read which. It may be in use all the same.
    Untold,
}

/// An index that the server calls invalid, and that nothing else accounts for.
pub struct InvalidIndex<'s> {
    way: Way,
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
    decision.facts.fix_kind =
        matches!(&v.way, Way::Drop(removal) if removal.sql.is_some()).then_some(FixActionKind::DropIndex);
    decision
}

fn word_invalid(v: &InvalidIndex<'_>, wording: &Wording<'_>) -> Words {
    let i = v.index;
    let (index, table) = (&i.name, &i.table);
    let table_name = format!("{}.{}", i.schema, i.table);
    let size = format::bytes(v.size);
    let sized = v.size > 0.0;
    let never_read = || {
        t!(
            "check.unused_index.summary.invalid_never_read",
            maintained = if v.maintained { "yes" } else { "no" },
            table = &table_name,
            sized = if sized { "yes" } else { "no" },
            size = &size
        )
    };
    let mut words = match &v.way {
        Way::Drop(removal) => Words {
            title: t!("check.unused_index.title.invalid", index = index, table = table),
            summary: [t!("check.unused_index.summary.invalid", index = index), never_read()].join(" "),
            fix: Some(Fix {
                summary: removal.advise(t!("check.unused_index.fix.invalid", table = &table_name)),
                sql: removal.sql.clone().map(Into::into),
                cost: sized.then(|| t!("check.unused_index.fix_cost", size = &size, table = &table_name)),
            }),
            ..Words::default()
        },
        Way::Look => Words {
            title: t!("check.invalid_index.unseen.title", index = index, table = table),
            summary: [t!("check.invalid_index.unseen.summary", index = index), never_read()].join(" "),
            fix: Some(Fix { summary: t!("check.invalid_index.unseen.fix", index = index), sql: None, cost: None }),
            ..Words::default()
        },
        Way::Finish => {
            let missing = i.missing_parts.as_ref().filter(|missing| missing.count > 0);
            let (title, summary) = match missing {
                Some(missing) => (
                    t!("check.invalid_index.incomplete.title", index = index, table = table),
                    t!(
                        "check.invalid_index.incomplete.summary",
                        index = index,
                        table = &table_name,
                        n = missing.count,
                        tables = partitions(missing, &i.schema),
                        unique = if i.is_unique { "yes" } else { "no" }
                    ),
                ),
                None => (
                    t!("check.invalid_index.unnoticed.title", index = index, table = table),
                    t!("check.invalid_index.unnoticed.summary", index = index, table = &table_name),
                ),
            };
            Words { title, summary, fix: wording.bring_back(i), ..Words::default() }
        }
        Way::Untold => Words {
            title: t!("check.invalid_index.untold.title", index = index, table = table),
            summary: t!("check.invalid_index.untold.summary", index = index, table = &table_name),
            fix: wording.bring_back(i),
            ..Words::default()
        },
    };
    let impact = if sized {
        t!("check.unused_index.impact.invalid", size = &size)
    } else {
        t!("check.unused_index.impact.invalid_unsized")
    };
    set_label(&mut words, impact);
    words.verify = vec![t!("check.unused_index.verify.invalid", index = index, table = &table_name)];
    let goes = !matches!(v.way, Way::Finish | Way::Untold);
    if let Some(defs) = i.definition.as_deref().filter(|_| goes).map(|definition| format!("{definition};")) {
        words.caveats.push(t!("check.unused_index.caveat.definition", definition = defs));
    }
    words
}

/// The partitions that lack their part, as a sentence names them. In the schema of the index, the table is enough.
pub fn partitions(missing: &MissingIndexParts, schema: &str) -> String {
    const NAMED: usize = 5;
    let name = |part: &culprit_model::MissingIndexPart| {
        if part.schema == schema { part.table.clone() } else { format!("{}.{}", part.schema, part.table) }
    };
    let named: Vec<String> = first_few(NAMED, missing.listed.iter().map(name));
    let more = u32::try_from(named.len()).map_or(0, |named| missing.count.saturating_sub(named));
    if more == 0 {
        return format::list(&named);
    }
    t!("check.invalid_index.incomplete.and_more", tables = named.join(", "), n = more)
}

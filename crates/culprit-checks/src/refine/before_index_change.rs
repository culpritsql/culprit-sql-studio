//! A fix that changes an index says first what has to end, or what to look at. It runs when every fix is settled.
use culprit_model::catalog::{IndexStat, TableStat};
use culprit_model::finding::{CatalogObjectRef, FixActionKind, IndexAdviceRole};
use culprit_model::i18n::Message;
use culprit_model::refinement::{BeforeFix, RefinementDecision, RefinementOutcome};
use culprit_model::sql::creates_index_for_grammar;
use culprit_model::{AdvicePart, GrammarProfile, SuggestedSql};

use super::{MAX_REFINE_SQL_BYTES, PortableFacts, RefinableFinding, RefineContext, RefinePlan, RefineTable};
use crate::index_changes::{IndexChange, IndexChanges};

pub const ID: &str = "before-index-change";

/// `None` for a fix without SQL, which nobody runs, and for one that changes no index.
fn index_change<'i, F: RefinableFinding>(
    finding: &F,
    grammar: &GrammarProfile,
    invalid: &[&'i IndexStat],
) -> Option<IndexChange<'i>> {
    let sql = finding.finding().fix.as_ref()?.sql.as_ref()?;
    let facts = finding.facts();
    let kind = facts.fix_kind.or_else(|| {
        if creates_index(sql, grammar) {
            return Some(FixActionKind::CreateIndex);
        }
        // Without a kind, a finding about several indexes can still change each of them in another way.
        facts.index_advice.map(|role| match role {
            IndexAdviceRole::Add => FixActionKind::AlterIndex,
            IndexAdviceRole::Cleanup => FixActionKind::DropIndex,
        })
    });
    Some(match kind? {
        FixActionKind::CreateIndex => IndexChange::New,
        FixActionKind::AlterIndex if facts.index_advice == Some(IndexAdviceRole::Add) => IndexChange::Rebuilt,
        FixActionKind::AlterIndex => IndexChange::Existing(Vec::new()),
        FixActionKind::DropIndex => IndexChange::Existing(dropped(invalid, &facts.catalog_refs)),
        _ => return None,
    })
}

/// The statement of a plan hint reaches a finding without a word about what it changes.
fn creates_index(sql: &SuggestedSql, grammar: &GrammarProfile) -> bool {
    match sql {
        SuggestedSql::Statement { text, .. } => {
            text.len() <= MAX_REFINE_SQL_BYTES && creates_index_for_grammar(text, grammar)
        }
        SuggestedSql::Advice(advice) => {
            // A name or a value can look like a word of the statement, so it isn't read.
            let words = advice.parts().iter().map(|part| match part {
                AdvicePart::Product { text } => text.as_str(),
                _ => " x ",
            });
            creates_index_for_grammar(&words.collect::<String>(), grammar)
        }
    }
}

/// The invalid indexes that the finding names, or those of its table if it names none.
fn dropped<'a>(invalid: &[&'a IndexStat], refs: &[CatalogObjectRef]) -> Vec<&'a IndexStat> {
    let named: Vec<_> = refs.iter().filter(|one| matches!(one, CatalogObjectRef::Index { .. })).collect();
    let concerns = |index: &&&IndexStat| {
        let of_table = |one: &CatalogObjectRef| one.table() == Some((index.schema.as_str(), index.table.as_str()));
        let one = |one: &&CatalogObjectRef| match one {
            CatalogObjectRef::Index { index: name, .. } => of_table(one) && *name == index.name,
            _ => false,
        };
        if named.is_empty() { refs.iter().any(of_table) } else { named.iter().any(one) }
    };
    invalid.iter().filter(concerns).copied().collect()
}

fn decide<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    changes: &IndexChanges<'_>,
    finding: &F,
) -> Option<(BeforeFix, Message)> {
    let change = index_change(finding, cx.profile.grammar(), &cx.snapshot.invalid_indexes)?;
    let refs = &finding.facts().catalog_refs;
    let tables = cx
        .snapshot
        .tables
        .iter()
        .map(RefineTable::table_stat)
        .filter(|table| refs.iter().any(|one| one.table() == Some((table.schema.as_str(), table.name.as_str()))));
    let tables: Vec<&TableStat> = tables.collect();
    let blocked = tables.iter().find(|table| table.unfinished_index_operation.is_some());
    changes.before(&change, blocked.or(tables.first()).copied())
}

pub fn apply<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &mut [F],
) -> Vec<RefinementDecision> {
    let snapshot = &cx.snapshot;
    let Some(changes) = IndexChanges::observe(cx.profile, snapshot.server, snapshot.taken_at) else {
        return Vec::new();
    };
    let mut trace = Vec::new();
    for entry in findings {
        let Some((first, said)) = decide(cx, &changes, entry) else { continue };
        match first {
            BeforeFix::EndIndexOperation => super::wrap_fix_summary_parts(
                entry,
                |fix| [said.render(), fix].join(" "),
                |fix| Message::prepend_paragraph(said.clone(), fix),
            ),
            BeforeFix::LookForBuild => super::prepend_verify_message(entry, said),
        }
        trace.push(RefinementDecision {
            rule: ID.into(),
            finding: entry.finding().id.to_string(),
            outcome: RefinementOutcome::BeforeFix { first },
            queries: Vec::new(),
            tables: entry.finding().facts.portable().catalog_refs.iter().filter_map(table_name).collect(),
        });
    }
    trace
}

fn table_name(one: &CatalogObjectRef) -> Option<String> {
    match one {
        CatalogObjectRef::Table { schema, table } => Some(format!("{schema}.{table}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests;

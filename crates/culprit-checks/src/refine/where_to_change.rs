//! A scan of a replica proposes changes that only its primary can make. It runs when every fix is settled.
use culprit_model::Profile;
use culprit_model::finding::{CatalogObjectRef, FixActionKind};
use culprit_model::i18n::Message;
use culprit_model::refinement::{RefinementDecision, RefinementOutcome, WhereToChange};

use super::{RefinableFinding, RefineContext, RefinePlan, RefineTable};

pub const ID: &str = "where-to-change";

pub(crate) fn said(place: WhereToChange) -> Message {
    match place {
        WhereToChange::Primary => culprit_model::message!("refine.where_to_change.primary"),
        WhereToChange::WritableDatabase => culprit_model::message!("refine.where_to_change.writable"),
    }
}

fn changes_data<F: RefinableFinding>(finding: &F, profile: &Profile) -> bool {
    let Some(fix) = &finding.finding().fix else { return false };
    let facts = finding.facts();
    match facts.fix_kind {
        Some(
            FixActionKind::CreateIndex
            | FixActionKind::DropIndex
            | FixActionKind::AlterIndex
            | FixActionKind::RefreshStatistics
            | FixActionKind::PinPlan,
        ) => true,
        Some(FixActionKind::EndSession | FixActionKind::RewriteQuery | FixActionKind::Diagnostic) => false,
        Some(FixActionKind::ChangeSetting | FixActionKind::Upkeep) | None => {
            let advice = fix.sql.as_ref().and_then(|sql| sql.as_advice());
            facts.index_advice.is_some()
                || advice.is_some_and(|sql| profile.dialect().advice_fragments().changes_data(sql))
        }
    }
}

pub fn apply<F: RefinableFinding, P: RefinePlan, C, V, W, Tb: RefineTable>(
    cx: &RefineContext<'_, F, P, C, V, W, Tb>,
    findings: &mut [F],
) -> Vec<RefinementDecision> {
    let Some(place) = cx.snapshot.where_to_change else { return Vec::new() };
    let changes = findings.iter_mut().filter(|finding| changes_data(*finding, cx.profile));
    let decisions = changes.map(|finding| {
        let said = said(place);
        super::wrap_fix_summary_parts(
            finding,
            |fix| [said.render(), fix].join(" "),
            |fix| Message::prepend_paragraph(said.clone(), fix),
        );
        let tables = finding.facts().catalog_refs.iter().filter_map(CatalogObjectRef::table);
        RefinementDecision {
            rule: ID.into(),
            finding: finding.finding().id.to_string(),
            outcome: RefinementOutcome::FixElsewhere { place },
            queries: Vec::new(),
            tables: tables.map(|(schema, table)| format!("{schema}.{table}")).collect(),
        }
    });
    decisions.collect()
}

#[cfg(test)]
mod tests;

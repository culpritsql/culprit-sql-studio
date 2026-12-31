//! What a shared copy of a finding keeps: every name and measurement, and no value from a query or a table.
//! The original finding and its reference keys stay untouched; only shareable copies are masked.

use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{Finding, FindingFacts};
use culprit_model::redact::{public, shown_name};
use culprit_model::sql::redact_sql_for_grammar;
use culprit_model::{AdviceDisclosure, AdviceSql, Profile, SuggestedSql, hide_secrets};

mod text;

/// Take the values out of a finding: out of its SQL, and out of each text by the roles of its arguments. `known_error`
/// gives the public label of an error that the engine documents.
pub fn redact_finding_fields<F>(
    finding: &mut Finding<F>,
    base_facts: impl Fn(&mut F) -> &mut FindingFacts,
    grammars: &[&GrammarProfile],
    owner: &Profile,
    known_error: &dyn Fn(&str) -> Option<String>,
) -> culprit_model::Result<()> {
    // Refuse the entire projection before changing any public field if a typed step is invalid.
    if let Some(fix) = &mut finding.fix
        && let Some(sql) = &fix.sql
    {
        fix.sql = project_fix_sql(sql, owner, grammars)?;
    }
    redact_finding_text(finding, base_facts, owner, known_error);
    Ok(())
}

fn project_fix_sql(
    sql: &SuggestedSql,
    owner: &Profile,
    grammars: &[&GrammarProfile],
) -> culprit_model::Result<Option<SuggestedSql>> {
    let redact = |step: &AdviceSql| step.redact(AdviceDisclosure::Redacted, owner.dialect(), owner.grammar());
    match sql {
        SuggestedSql::Advice(step) => Ok(Some(SuggestedSql::Advice(redact(step)?))),
        SuggestedSql::Statement { text, source, follow_up } => {
            // Validate product guidance even when the evidence grammars disagree on the captured statement.
            let follow_up = follow_up.as_ref().map(redact).transpose()?;
            Ok(mask_finding_text(text, grammars, redact_sql_for_grammar).map(|text| SuggestedSql::Statement {
                text,
                source: *source,
                follow_up,
            }))
        }
    }
}

fn redact_finding_text<F>(
    finding: &mut Finding<F>,
    base_facts: impl Fn(&mut F) -> &mut FindingFacts,
    owner: &Profile,
    known_error: &dyn Fn(&str) -> Option<String>,
) {
    let recorded = std::mem::take(&mut base_facts(&mut finding.facts).messages);
    let messages = text::withhold_values(finding, recorded, owner, known_error);
    let facts = base_facts(&mut finding.facts);
    facts.messages = messages;
    share_facts(facts, owner.grammar());
    finding.subject.name = shown_name(&finding.subject.name, owner.grammar());
}

/// Decides for each fact whether a shared copy keeps it. A new fact doesn't compile without a decision here: names, IDs,
/// numbers and roles stay, and a fact that is left out says why.
fn share_facts(facts: &mut FindingFacts, grammar: &GrammarProfile) {
    let FindingFacts {
        advice,
        cause,
        workload_dependency,
        table,
        catalog_refs,
        histogram_columns,
        index_keys,
        deadlock_group,
        incidents,
        lock_wait,
        recorded_statement,
        sampled_hour,
        plan_change,
        plan_timeline,
        recommended_plan,
        runtime_variation,
        bloat,
        log_write,
        large_rows,
        storage_point,
        query_part,
        query_share,
        used_storage,
        storage_files,
        cleanup_holder,
        cleanup_horizon,
        cleanup_retention_key,
        cleanup_visibility_complete,
        cleanup_tied_holders,
        nothing_to_check,
        outlook,
        statement,
        uncosted_plan_explained,
        explains_elapsed_time,
        refine_role,
        fix_kind,
        index_advice,
        signal_slot,
        focuses_plan_view,
        last_seen_by_first_scan,
        messages,
        plan_baseline,
        rule_id,
        original_row,
    } = facts;
    public((
        advice,
        cause,
        workload_dependency,
        catalog_refs,
        incidents,
        lock_wait,
        recorded_statement, // Its text is only here as a digest without values.
        sampled_hour,       // The same.
        plan_change,
        recommended_plan,
        runtime_variation,
        bloat,
        log_write,
        large_rows,
        query_part,
        query_share,
        used_storage,
        storage_files, // The host names each file as the shared scan does.
        cleanup_horizon,
        cleanup_visibility_complete,
        cleanup_tied_holders,
        nothing_to_check,
        outlook,
        uncosted_plan_explained,
        explains_elapsed_time,
        refine_role,
        fix_kind,
        index_advice,
        signal_slot,
        focuses_plan_view,
        last_seen_by_first_scan,
        messages, // The values are out of its arguments already.
        plan_baseline,
    ));
    for name in histogram_columns.iter_mut().chain(index_keys).chain(table) {
        *name = shown_name(name, grammar);
    }
    if let Some(group) = deadlock_group {
        group.share(grammar);
    }
    if let Some(row) = original_row {
        row.hide_secrets();
    }
    hide_secrets(cleanup_holder.iter_mut().chain(cleanup_retention_key));
    // A rule is named by its check. Anything else in its place could be text.
    let is_rule = |id: &str| !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c));
    *rule_id = rule_id.take().filter(|id| is_rule(id));
    // It holds the text of a migration's statement, and its place allows an edit only in the original document.
    *statement = None;
    // Both are only used while the findings are made, and no copy saves them. The first one is unmasked text.
    *plan_timeline = None;
    *storage_point = None;
}

pub fn mask_finding_text(
    text: &str,
    grammars: &[&GrammarProfile],
    redact: impl Fn(&str, &GrammarProfile) -> String,
) -> Option<String> {
    let mut masked = None;
    for grammar in grammars {
        let candidate = redact(text, grammar);
        if candidate == text {
            continue;
        }
        // Every reader sees the original bytes. If two masks disagree, withhold the field
        // so an earlier substitution cannot hide a literal from another reader.
        if masked.as_ref().is_some_and(|previous| previous != &candidate) {
            return None;
        }
        masked = Some(candidate);
    }
    Some(masked.unwrap_or_else(|| text.to_owned()))
}

/// Plan engine and identifier references on one workload query for evidence-grammar collection.
pub struct FindingQueryEvidence<'a> {
    pub id: &'a str,
    pub current_plan: Option<(&'a culprit_model::EngineId, Option<&'a str>)>,
    pub retained_plan: Option<(&'a culprit_model::EngineId, Option<&'a str>)>,
}

/// Collect every SQL grammar required to safely mask `finding` against its referenced plans and native facts.
pub fn collect_finding_evidence_grammars<'a, F: culprit_model::EngineOwners<culprit_model::EngineId>>(
    finding: &Finding<F>,
    base_facts: &FindingFacts,
    queries: impl IntoIterator<Item = FindingQueryEvidence<'a>>,
    roster: &culprit_model::Roster,
    grammars: &mut Vec<&'static GrammarProfile>,
) -> culprit_model::Result<()> {
    use std::collections::BTreeSet;

    let mut add = |grammar: &'static GrammarProfile| {
        if !grammars.iter().any(|existing| std::ptr::eq(*existing, grammar)) {
            grammars.push(grammar);
        }
    };
    let native_claims = culprit_model::OwnerVisitor::collect(&finding.facts)
        .map_err(|_| culprit_model::EngineRefusal::InvalidSource)?;
    let has_native_evidence = !native_claims.owners().is_empty();
    for owner_id in native_claims.owners() {
        add(roster.require(owner_id)?.grammar());
    }

    let primary_query = finding
        .queries
        .first()
        .map(|query| query.id.as_str())
        .filter(|id| finding.queries.iter().all(|query| query.id == *id));
    let baseline = base_facts.plan_baseline.as_ref().map(|baseline| baseline.query.as_str());
    let disjoint_baseline = baseline.is_some_and(|id| Some(id) != primary_query);
    let referenced: BTreeSet<_> = finding.queries.iter().map(|query| query.id.as_str()).chain(baseline).collect();
    let mut missing = referenced.clone();
    let mut linked = Vec::new();
    let unbound_node = finding.queries.iter().any(|query| query.plan_node.is_some());
    let timing_comparison = matches!(
        base_facts.runtime_variation,
        Some(culprit_model::finding::FindingRuntimeVariation::PlanAverages { .. })
    );
    let mut plan_ids: BTreeSet<_> = base_facts
        .plan_change
        .iter()
        .flat_map(|change| [change.from.as_str(), change.to.as_str()])
        .chain(base_facts.recommended_plan.iter().map(|plan| plan.plan.as_str()))
        .collect();
    let unbound_text = plan_ids.is_empty();

    for query in queries {
        if !referenced.contains(query.id) {
            continue;
        }
        linked.push(query.id);
        if query.current_plan.is_some() {
            missing.remove(query.id);
        }
        for (engine_id, plan_id) in query.current_plan.into_iter().chain(query.retained_plan) {
            add(roster.require(engine_id)?.grammar());
            if primary_query == Some(query.id)
                && let Some(id) = plan_id
            {
                plan_ids.remove(id);
            }
        }
    }
    if has_native_evidence
        || unbound_text
        || unbound_node
        || timing_comparison
        || disjoint_baseline
        || !culprit_model::workload::QueryPositions::new(linked).is_complete()
        || !missing.is_empty()
        || !plan_ids.is_empty()
    {
        for engine in roster.engines() {
            add(engine.grammar());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

use super::{BuiltinPlan, Snapshot, SnapshotShare};
use crate::{QueryStat, Workload};
use culprit_model::redact::{redact_baseline_with, redact_native_identity, redact_scope, redact_scoped_message};
use culprit_model::{SensitiveKind, workload::RuntimePopulationCatalog};

impl SnapshotShare<'_, '_> {
    pub(super) fn workload<E>(
        &self,
        shared: &mut Snapshot,
        redact_nested_plan: &impl Fn(&BuiltinPlan) -> Result<BuiltinPlan, E>,
    ) -> Result<(), E> {
        retain_public_population(&mut shared.runtime_populations);
        let Some(workload) = &mut shared.workload else { return Ok(()) };
        self.workload_metadata(workload);
        let mut rejected_summary = false;
        for query in &mut workload.queries {
            self.query_details(query, redact_nested_plan)?;
            for variant in &mut query.plans {
                variant.native_identity = None;
                variant.compiled = None;
                if let Some(summary) = &mut variant.page_server_reads
                    && self.redaction.page_server_reads(summary).is_err()
                {
                    variant.page_server_reads = None;
                    rejected_summary = true;
                }
            }
        }
        if rejected_summary {
            shared.record_unavailable_evidence(
                crate::source_id::QUERY_STORE,
                culprit_model::message!("view.page_server_reads.invalid"),
            );
        }
        Ok(())
    }

    fn workload_metadata(&self, workload: &mut Workload) {
        if let Some(population) = &mut workload.population {
            redact_native_identity(population, self.lookup);
        }

        retain_public_population(&mut workload.population_catalog);
        workload.source = redact_scope(&workload.source, self.lookup);
        workload.source_label = None;
        if let Some(counters) = &mut workload.counter_set {
            counters.members = std::mem::take(&mut counters.members)
                .into_iter()
                .map(|(node, epoch)| (self.lookup.mask(SensitiveKind::Node, &node), epoch))
                .collect();
        }
        for reference in &mut workload.history_inputs {
            redact_baseline_with(reference, self.lookup);
        }
    }

    fn query_details<E>(
        &self,
        query: &mut QueryStat,
        redact_nested_plan: &impl Fn(&BuiltinPlan) -> Result<BuiltinPlan, E>,
    ) -> Result<(), E> {
        let profile = self.profile;
        let grammar = self.profile.grammar();
        for wait in &mut query.waits {
            self.waits.redact_stat(wait);
        }
        // Shared query labels and metrics are not authority for a current native lookup.
        if let Some(costs) = query.costs.as_mut() {
            if let Some(resources) = costs.clickhouse.as_mut() {
                resources.redact_examples(self.lookup);
            }
            if let Some(error) = &mut costs.top_error
                && !error.is_empty()
            {
                *error = self.labels.statement_error(profile, error);
            }
        }
        query.native_identity = None;
        query.native_plan_identity = None;
        query.text = self.statement(&query.text);
        let redact_object = |name: &str| culprit_model::sql::redact_identifier_chain_for_grammar(name, grammar);
        query.object_name = query.object_name.as_deref().and_then(redact_object);
        query.resolved_write_target = query.resolved_write_target.as_deref().and_then(redact_object);
        query.parameters = query.parameters.as_ref().map(|_| "?".into());
        query.plan = query.plan.as_ref().map(redact_nested_plan).transpose()?;
        if let Some(history) = &mut query.plan_history {
            history.source.redact(|message| redact_scoped_message(message, self.lookup));
            history.note.redact(|message| redact_scoped_message(message, self.lookup));
            history.captured_plan = history.captured_plan.as_ref().map(redact_nested_plan).transpose()?;
        }
        Ok(())
    }
}

/// Only a valid, unpartitioned catalog proves plan eligibility without exposing endpoints or replica names.
fn retain_public_population(population: &mut Option<RuntimePopulationCatalog>) {
    if !population.as_ref().is_some_and(|catalog| catalog.is_valid() && !catalog.partitioned) {
        *population = None;
    }
}

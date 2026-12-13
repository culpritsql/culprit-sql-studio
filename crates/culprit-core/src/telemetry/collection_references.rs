//! Definition closure belongs to an observation; native IDs and optional plans have no engine-specific meaning here.
mod memory;
use super::{
    CollectionDescription, CompilerAdmissionReferences, DIAGNOSTICS_SOURCE, DiagnosticCheckpoint,
    DiagnosticCheckpointPart, DiagnosticRevision, SourceObservation, TelemetryRecord,
};
use culprit_model::NativeIdentity;
use culprit_model::runtime_measurement::NativeDefinitionReference;
use culprit_protocol::{DefinitionCoverage, ReferenceCoverage};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct RequiredDefinitions(BTreeMap<NativeIdentity, Option<String>>);
impl RequiredDefinitions {
    fn accepts(&self, reference: &NativeDefinitionReference) -> bool {
        self.0.get(&reference.native).is_none_or(|before| *before == reference.definition_id)
    }
    fn record(&mut self, reference: &NativeDefinitionReference) {
        self.0.insert(reference.native.clone(), reference.definition_id.clone());
    }
    fn coverage(&self, available: impl Fn(&NativeIdentity, &str) -> bool, unidentified: usize) -> DefinitionCoverage {
        let resolved =
            self.0.iter().filter(|(native, id)| id.as_deref().is_some_and(|id| available(native, id))).count() as u32;
        let required = (self.0.len() + unidentified) as u32;
        DefinitionCoverage { required, resolved, unresolved: required - resolved }
    }
    fn declared_references_resolve(&self, available: impl Fn(&NativeIdentity, &str) -> bool) -> bool {
        self.0.iter().all(|(native, id)| id.as_deref().is_none_or(|id| available(native, id)))
    }
}
struct ObservedPlan {
    native: NativeIdentity,
    query_native: NativeIdentity,
    query_definition_id: Option<String>,
}
#[derive(Default)]
pub struct ObservationReferences {
    required_queries: RequiredDefinitions,
    required_plans: RequiredDefinitions,
    unidentified_queries: BTreeSet<NativeIdentity>,
    plans: BTreeMap<String, ObservedPlan>,
    plan_queries: BTreeMap<NativeIdentity, Option<NativeDefinitionReference>>,
    queries: BTreeMap<String, NativeIdentity>,
    unavailable_payloads: u32,
    state_rows: BTreeMap<String, u32>,
    pub diagnostic_revisions: Vec<DiagnosticRevision>,
    pub diagnostic_parts: Vec<DiagnosticCheckpointPart>,
    pub activity: super::ActivityRecords,
    memory: memory::GrantReferences,
    compiler_admission: CompilerAdmissionReferences,
}
impl<'a> FromIterator<&'a TelemetryRecord> for ObservationReferences {
    fn from_iter<T: IntoIterator<Item = &'a TelemetryRecord>>(rows: T) -> Self {
        let mut references = Self::default();
        for row in rows {
            references.record(row);
        }
        references
    }
}

impl ObservationReferences {
    pub fn accepts_page(&self, records: &[TelemetryRecord]) -> bool {
        let mut queries = RequiredDefinitions::default();
        let mut plans = RequiredDefinitions::default();
        let mut plan_queries = BTreeMap::new();
        for key in records.iter().filter_map(TelemetryRecord::measurement_key) {
            if let Some(plan) = &key.references.plan {
                let query = &key.references.query;
                if self.plan_queries.get(&plan.native).is_some_and(|before| before != query)
                    || plan_queries.get(&plan.native).is_some_and(|before| before != query)
                {
                    return false;
                }
                plan_queries.insert(plan.native.clone(), query.clone());
            }
            for (reference, known, page) in [
                (key.references.query.as_ref(), &self.required_queries, &mut queries),
                (key.references.plan.as_ref(), &self.required_plans, &mut plans),
            ] {
                if let Some(reference) = reference {
                    if !known.accepts(reference) || !page.accepts(reference) {
                        return false;
                    }
                    page.record(reference);
                }
            }
        }
        true
    }
    pub fn record(&mut self, record: &TelemetryRecord) {
        self.activity.record(record);
        self.unavailable_payloads +=
            record.definition_payloads().map(|field| u32::from(!field.payload.is_available())).sum::<u32>();
        match record {
            TelemetryRecord::QueryDefinition(row) => {
                self.queries.insert(row.id.clone(), row.identity.native());
            }
            TelemetryRecord::PlanDefinition(row) => {
                self.plans.insert(
                    row.id.clone(),
                    ObservedPlan {
                        native: row.identity.native(),
                        query_native: row.identity.query.native(),
                        query_definition_id: row.query_definition_id.clone(),
                    },
                );
            }
            TelemetryRecord::Operational(row) => {
                self.compiler_admission.record(row);
                if let Some(grant) = row.body.execution_grant() {
                    self.memory.record(grant);
                }
                if let crate::ObservationBody::DiagnosticRevision(revision) = &row.body {
                    self.diagnostic_revisions.push((**revision).clone());
                }
                *self.state_rows.entry(row.source.to_string()).or_default() += 1;
            }
            TelemetryRecord::DiagnosticCheckpoint(part) => {
                self.diagnostic_parts.push(part.clone());
            }
            TelemetryRecord::ObjectDefinition(row) => {
                *self.state_rows.entry(row.source.to_string()).or_default() += 1;
            }
            TelemetryRecord::WaitCounter(row) => {
                *self.state_rows.entry(row.source.to_string()).or_default() += 1;
            }
            TelemetryRecord::Replication(row) => {
                *self.state_rows.entry(row.source.to_string()).or_default() += 1;
            }
            TelemetryRecord::Tuning(row) => {
                *self.state_rows.entry(row.source.to_string()).or_default() += 1;
            }
            TelemetryRecord::Setting(row) => {
                *self.state_rows.entry(row.source.to_string()).or_default() += 1;
            }
            _ => {
                if let Some(key) = record.measurement_key() {
                    if let Some(query) = &key.references.query {
                        self.required_queries.record(query);
                    } else {
                        self.unidentified_queries.insert(key.native.clone());
                    }
                    if let Some(plan) = &key.references.plan {
                        self.required_plans.record(plan);
                        self.plan_queries.insert(plan.native.clone(), key.references.query.clone());
                    }
                }
            }
        }
    }
    fn plan_is_resolved(&self, native: &NativeIdentity, id: &str) -> bool {
        let Some(plan) = self.plans.get(id) else { return false };
        let Some(query_definition_id) = plan.query_definition_id.as_ref() else { return false };
        let Some(query) = self.plan_queries.get(native).and_then(Option::as_ref) else { return false };
        plan.native == *native
            && plan.query_native == query.native
            && query.definition_id.as_ref() == Some(query_definition_id)
            && self.queries.get(query_definition_id) == Some(&query.native)
    }
    fn diagnostics_complete(&self, source: Option<&CollectionDescription>) -> bool {
        let Some(source) = source else {
            return self.diagnostic_parts.is_empty() && self.diagnostic_revisions.is_empty();
        };
        let SourceObservation::Diagnostics(description) = &source.observation else {
            return self.diagnostic_parts.is_empty() && self.diagnostic_revisions.is_empty();
        };
        if source.source != DIAGNOSTICS_SOURCE
            || self.diagnostic_revisions.len() != description.records as usize
            || self.diagnostic_parts.len() != description.checkpoint_records as usize
        {
            return false;
        }
        let Ok(checkpoint) = DiagnosticCheckpointPart::assemble(self.diagnostic_parts.clone()) else {
            return false;
        };
        checkpoint.controller_version == description.controller_version
            && checkpoint.target == source.target
            && checkpoint.input == description.parent
            && self.diagnostic_revisions.iter().all(|revision| {
                revision.is_valid()
                    && revision.controller_version == description.controller_version
                    && revision.analyzed_at == description.analyzed_at
                    && revision.episode.scope.target == source.target
            })
    }
    pub fn diagnostic_checkpoint(&self) -> Option<DiagnosticCheckpoint> {
        (!self.diagnostic_parts.is_empty())
            .then(|| DiagnosticCheckpointPart::assemble(self.diagnostic_parts.clone()).ok())
            .flatten()
    }
    pub fn coverage(&self, source_rechecked: bool, source: Option<&CollectionDescription>) -> ReferenceCoverage {
        let queries = self
            .required_queries
            .coverage(|native, id| self.queries.get(id) == Some(native), self.unidentified_queries.len());
        let plans = self.required_plans.coverage(|native, id| self.plan_is_resolved(native, id), 0);
        let activity =
            source.and_then(|source| source.observation.activity()).map(|snapshot| self.activity.coverage(snapshot));
        let integrity_complete = source_rechecked
            && self.diagnostics_complete(source)
            && self.memory.complete(source)
            && self.compiler_admission.complete(source)
            && self.required_queries.declared_references_resolve(|native, id| self.queries.get(id) == Some(native))
            && self.required_plans.declared_references_resolve(|native, id| self.plan_is_resolved(native, id))
            && self.plans.values().all(|plan| {
                plan.query_definition_id.as_ref().is_none_or(|id| self.queries.get(id) == Some(&plan.query_native))
            })
            && source.and_then(|source| source.observation.snapshot()).is_none_or(|snapshot| {
                snapshot
                    .sources
                    .iter()
                    .all(|source| self.state_rows.get(&source.source).copied().unwrap_or(0) == source.records)
            })
            && activity.as_ref().is_none_or(|activity| activity.complete);
        ReferenceCoverage {
            complete: integrity_complete && queries.complete() && plans.complete(),
            integrity_complete,
            queries,
            plans,
            unavailable_payloads: self.unavailable_payloads,
            activity,
        }
    }
}

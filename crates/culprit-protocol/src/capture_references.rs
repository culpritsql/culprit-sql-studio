//! Cross-page definition integrity and stream membership for a single capture.
use super::{ActivityReferenceCoverage, DefinitionCoverage, DefinitionReference, ReferenceCoverage};
use culprit_model::{
    NativeIdentity, StateSourceCoverage,
    identity::{NativePlanIdentity, NativeQueryIdentity},
    runtime_measurement::{NativeDefinitionReference, NativeMeasurementKey, StatementReferences},
};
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
    /// An absent definition ID is unresolved but transportable. A claimed ID
    /// that does not resolve to the original native identity breaks integrity.
    fn resolve(
        &self,
        unidentified: usize,
        available: impl Fn(&NativeIdentity, &str) -> bool,
    ) -> (DefinitionCoverage, bool) {
        let mut resolved = 0;
        let mut intact = true;
        for (native, id) in &self.0 {
            if let Some(id) = id {
                if available(native, id) {
                    resolved += 1;
                } else {
                    intact = false;
                }
            }
        }
        let required = (self.0.len() + unidentified) as u32;
        (DefinitionCoverage { required, resolved, unresolved: required - resolved }, intact)
    }
}

struct ObservedPlan {
    native: NativeIdentity,
    query_native: NativeIdentity,
    query_definition_id: Option<String>,
}
#[derive(Default)]
struct MeasurementReferences {
    queries: RequiredDefinitions,
    plans: RequiredDefinitions,
    plan_queries: BTreeMap<NativeIdentity, Option<NativeDefinitionReference>>,
}

impl MeasurementReferences {
    fn accepts(&self, references: &StatementReferences) -> bool {
        references.query.as_ref().is_none_or(|query| self.queries.accepts(query))
            && references.plan.as_ref().is_none_or(|plan| {
                self.plans.accepts(plan)
                    && self.plan_queries.get(&plan.native).is_none_or(|query| query == &references.query)
            })
    }

    fn record(&mut self, references: &StatementReferences) {
        if let Some(query) = &references.query {
            self.queries.record(query);
        }
        if let Some(plan) = &references.plan {
            self.plans.record(plan);
            self.plan_queries.insert(plan.native.clone(), references.query.clone());
        }
    }
}

/// References accumulated from accepted pages of one capture. Native row
/// admission stays with the reader that understands that row's evidence.
#[derive(Default)]
pub struct CaptureReferences {
    required: MeasurementReferences,
    unidentified_queries: BTreeSet<NativeIdentity>,
    plans: BTreeMap<String, ObservedPlan>,
    queries: BTreeMap<String, NativeIdentity>,
    unavailable_payloads: u32,
    state_rows: BTreeMap<String, u32>,
}

impl CaptureReferences {
    /// Check both prior pages and conflicts inside this page without committing a partial page.
    pub fn accepts_page<'a>(&self, measurements: impl IntoIterator<Item = &'a NativeMeasurementKey>) -> bool {
        let mut page = MeasurementReferences::default();
        for key in measurements {
            if !self.required.accepts(&key.references) || !page.accepts(&key.references) {
                return false;
            }
            page.record(&key.references);
        }
        true
    }

    pub fn record_measurement(&mut self, key: &NativeMeasurementKey) {
        if key.references.query.is_none() {
            self.unidentified_queries.insert(key.native.clone());
        }
        self.required.record(&key.references);
    }

    pub fn record_query(&mut self, id: &str, identity: &NativeQueryIdentity) {
        self.queries.insert(id.to_owned(), identity.native());
    }

    pub fn record_plan(&mut self, id: &str, identity: &NativePlanIdentity, query_definition_id: Option<&str>) {
        self.plans.insert(
            id.to_owned(),
            ObservedPlan {
                native: identity.native(),
                query_native: identity.query.native(),
                query_definition_id: query_definition_id.map(str::to_owned),
            },
        );
    }

    pub fn record_payloads<'a>(&mut self, fields: impl Iterator<Item = DefinitionReference<'a>>) {
        self.unavailable_payloads += fields.map(|field| u32::from(!field.payload.is_available())).sum::<u32>();
    }

    pub fn record_state_row(&mut self, source: &str) {
        *self.state_rows.entry(source.to_owned()).or_default() += 1;
    }

    fn plan_is_resolved(&self, native: &NativeIdentity, id: &str) -> bool {
        let Some(plan) = self.plans.get(id) else { return false };
        let Some(query_definition_id) = plan.query_definition_id.as_ref() else { return false };
        let Some(query) = self.required.plan_queries.get(native).and_then(Option::as_ref) else { return false };
        plan.native == *native
            && plan.query_native == query.native
            && query.definition_id.as_ref() == Some(query_definition_id)
            && self.queries.get(query_definition_id) == Some(&query.native)
    }

    pub fn coverage(
        &self,
        source_verified: bool,
        sources: Option<&[StateSourceCoverage]>,
        activity: Option<ActivityReferenceCoverage>,
    ) -> ReferenceCoverage {
        let (queries, queries_intact) = self
            .required
            .queries
            .resolve(self.unidentified_queries.len(), |native, id| self.queries.get(id) == Some(native));
        let (plans, plans_intact) = self.required.plans.resolve(0, |native, id| self.plan_is_resolved(native, id));
        let integrity_complete = source_verified
            && queries_intact
            && plans_intact
            && self.plans.values().all(|plan| {
                plan.query_definition_id.as_ref().is_none_or(|id| self.queries.get(id) == Some(&plan.query_native))
            })
            && sources.is_none_or(|sources| {
                sources.iter().all(|source| self.state_rows.get(&source.source).copied().unwrap_or(0) == source.records)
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

#[cfg(test)]
mod tests;

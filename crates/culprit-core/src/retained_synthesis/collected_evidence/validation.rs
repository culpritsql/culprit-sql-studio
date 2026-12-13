use super::{DeliveryProblem, Result, invalid};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::*;
use culprit_evidence::original_projection::{OriginalProjection, references, window::hours};
use culprit_model::runtime_measurement::StatementReferences;
use culprit_model::{identity::DatabaseIdentity, locate_error};
use culprit_protocol::{CapturedRange, CollectionTarget};
use std::collections::BTreeMap;

/// Keep the native interval and collector clock independent. Both warehouse and
/// borrowed projections must bind the returned positions before any population is built.
pub(super) fn capture(
    original: &dyn OriginalProjection<NativeProjection>,
) -> Result<(&DatabaseIdentity, CapturedRange)> {
    let source = original.source();
    let CollectionTarget::Database(database) = &source.target else { return Err(locate_error!(invalid())) };
    let history = source.query_history().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    if !source.target.is_valid()
        || !source.partition_is_consistent()
        || !history.is_valid()
        || hours(&history.interval.from, &history.interval.until)? <= 0.0
    {
        return Err(locate_error!(invalid()));
    }
    let range = source.captured_range()?;
    references::validate_projection(original, &range.scope_id, source.observation.collection().streams())?;
    Ok((database, range))
}

pub(super) fn time(value: &str) -> Result<chrono::DateTime<chrono::FixedOffset>> {
    chrono::DateTime::parse_from_rfc3339(value).map_err(|_| locate_error!(invalid()))
}

pub(super) struct Definitions<'a> {
    source: &'a CollectionDescription,
    queries: BTreeMap<&'a str, &'a QueryDefinition>,
    plans: BTreeMap<&'a str, &'a PlanDefinition>,
}
pub(super) struct Joined<'a> {
    pub query: Option<&'a QueryDefinition>,
    pub plan: Option<&'a PlanDefinition>,
}
impl<'a> Definitions<'a> {
    pub fn new(capture: &'a dyn OriginalProjection<NativeProjection>) -> Result<Self> {
        let mut definitions = Self { source: capture.source(), queries: BTreeMap::new(), plans: BTreeMap::new() };
        for record in capture.records() {
            match &record.row().record {
                TelemetryRecord::QueryDefinition(query) => {
                    insert_unique(&mut definitions.queries, &query.id, query)?;
                }
                TelemetryRecord::PlanDefinition(plan) => {
                    insert_unique(&mut definitions.plans, &plan.id, plan)?;
                }
                _ => (),
            }
        }
        Ok(definitions)
    }

    pub fn join(&self, references: &StatementReferences) -> Result<Joined<'a>> {
        let query_id = references.query.as_ref().and_then(|reference| reference.definition_id.as_deref());
        let plan_id = references.plan.as_ref().and_then(|reference| reference.definition_id.as_deref());
        let query = query_id.and_then(|id| self.queries.get(id).copied());
        let plan = plan_id.and_then(|id| self.plans.get(id).copied());
        let query = references
            .bind_query_definition(self.source, query)
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
        let plan = references
            .bind_plan_definition(self.source, plan)
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
        Ok(Joined { query, plan })
    }
}

fn insert_unique<'a, T>(map: &mut BTreeMap<&'a str, &'a T>, id: &'a str, record: &'a T) -> Result<()> {
    if map.insert(id, record).is_some() {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

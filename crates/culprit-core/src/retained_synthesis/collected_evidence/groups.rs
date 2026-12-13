//! Bind source-validated native definitions and the registered plan parser to the history projection.
use super::{PreparedPopulation, Result, RetainedAccess, invalid, populations, validation};
use crate::{
    evidence::NativeProjection,
    telemetry::{CollectionDescription, PlanDefinition},
};
use culprit_evidence::original_projection::{
    OriginalProjection,
    window::{
        history::{BoundDefinitions, Plan, Statement},
        merge::QuerySource,
    },
};
use culprit_model::locate_error;
use culprit_mssql::query_store::page_server_reads::PageServerReadSummary;

pub(super) fn source(source: &CollectionDescription) -> QuerySource<'_> {
    QuerySource { target: &source.target, partition: &source.partition, name: &source.source }
}

pub(super) fn plan(definition: &PlanDefinition) -> Plan<'_> {
    Plan { id: &definition.id, identity: &definition.identity, payload: &definition.plan }
}

pub(super) fn prepare<'a>(
    capture: &dyn OriginalProjection<NativeProjection>,
    definitions: &validation::Definitions<'a>,
    rows: &populations::NativeRows<'a>,
    engine: RetainedAccess<'_>,
) -> Result<PreparedPopulation> {
    let history = capture.source().query_history().ok_or_else(|| locate_error!(invalid()))?;
    rows.prepare(
        capture,
        source(capture.source()),
        history,
        |references| {
            let joined = definitions.join(references)?;
            Ok(BoundDefinitions {
                query: joined.query.map(|query| Statement {
                    identity: &query.identity,
                    origin: query.origin,
                    sql: &query.sql,
                    variant_family: query.variant_family.as_ref(),
                }),
                plan: joined.plan.map(plan),
            })
        },
        |text| engine.parse(text),
        PageServerReadSummary::retained,
    )
}

//! Bind source-validated native definitions and the registered plan parser to the history projection.
use super::{PreparedPopulation, Result, RetainedAccess, invalid, validation};
use crate::{
    evidence::NativeProjection,
    telemetry::{CollectionDescription, TelemetryRecord},
};
use culprit_evidence::original_projection::{
    OriginalProjection,
    window::{
        history::{BoundDefinitions, Plan, Statement},
        populations,
        scope::QuerySource,
    },
};
use culprit_model::{identity::NativeIdentity, locate_error};
use culprit_mssql::query_store::page_server_reads::{PageServerReadStatistics, PageServerReadSummary};
use culprit_protocol::query_definitions::PlanDefinition;

pub(super) fn source(source: &CollectionDescription) -> Result<QuerySource<'_>> {
    let history = source.query_history().ok_or_else(|| locate_error!(invalid()))?;
    Ok(QuerySource { target: &source.target, partition: &source.partition, name: &source.source, history })
}

pub(super) fn plan(definition: &PlanDefinition) -> Plan<'_> {
    Plan { id: &definition.id, identity: &definition.identity, payload: &definition.plan }
}

type NativeRows<'a> = populations::NativeRows<'a, TelemetryRecord, PageServerReadStatistics>;

pub(super) fn index<'a>(
    capture: &'a dyn OriginalProjection<NativeProjection>,
    requested: Option<&NativeIdentity>,
) -> Result<populations::PopulationIndex<'a, TelemetryRecord, PageServerReadStatistics>> {
    let mut index = populations::PopulationIndex::new(source(capture.source())?, requested)?;
    for record in capture.records() {
        let row = record.row();
        match &row.record {
            TelemetryRecord::QueryRuntime(runtime) => index.runtime(row, runtime)?,
            TelemetryRecord::QueryWaits(wait) => index.wait(row, wait)?,
            _ => (),
        }
    }
    Ok(index)
}

pub(super) fn prepare<'a>(
    capture: &dyn OriginalProjection<NativeProjection>,
    definitions: &validation::Definitions<'a>,
    rows: &NativeRows<'a>,
    engine: RetainedAccess<'_>,
) -> Result<PreparedPopulation> {
    rows.prepare(
        capture,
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

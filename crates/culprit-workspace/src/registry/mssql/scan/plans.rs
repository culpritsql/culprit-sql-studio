//! Host-bound cached/retained plan proof, export and replay tests routed through `MssqlBinding`.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::plan_cache::definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition};

use culprit_mssql_portable::capture::MssqlDataset;

use super::super::MssqlBinding;
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_core::{
    analysis::plan_presentation::{PlanInput, insights_in},
    telemetry::*,
};
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity};
use culprit_model::{error::Result, identity::DatabaseIdentity};
use culprit_mssql::{
    plan_cache::reads::capture::retained_definitions::bounded_budget,
    row::{NativeRow, Val},
};
use culprit_mssql_provider::{
    CacheRead,
    native_test_support::scripted::{cache as native, replace},
};
use culprit_plans::insights::PlanInsight;
use culprit_portable_roster::PlanView;
use culprit_portable_roster::{BuiltinPlan as Plan, engine_ids};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, NativeReadContext, SourcePartition, SourceShutdown, TelemetryStream,
};
use culprit_read::ReadBatch;

mod relational_inputs;
mod retained_definitions;
mod retained_parameters;

pub(super) fn roster() -> culprit_model::Roster {
    culprit_portable_roster::builtin_roster()
}

pub(super) fn mssql_owner() -> culprit_model::Engine {
    roster().require(&engine_ids::MSSQL).unwrap()
}

fn test_read_context(database: &str) -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(engine_ids::MSSQL, database, "controlled-fixture.invalid", 1433, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("controlled-test"),
                native: NativeIdentity::new("instance"),
            }),
            epoch: Some("controlled-native-epoch".into()),
        },
        observed_from: "2026-11-14T12:00:00Z".into(),
        observed_until: "2026-11-14T12:00:01Z".into(),
        database_writable: None,
    }
}

pub(super) fn test_source(dataset: SnapshotDataset) -> CollectionDescription {
    let read = test_read_context("app");
    CollectionDescription {
        target: read.target,
        partition: read.partition,
        source: "controlled-cache-source".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: read.observed_from,
            observed_until: read.observed_until,
            records: 1,
            sources: vec![StateSourceCoverage::observed("controlled-native".into(), 1, true)],
        }),
    }
}

pub(super) fn insights_for(plan: &Plan) -> Vec<PlanInsight> {
    let roster = roster();
    insights_in(PlanInput::from_view(PlanView::resolve(plan, &roster).unwrap())).unwrap().items
}

fn app_authority(at: &str) -> NativeRow {
    replace(
        &native::grant_authority(at),
        &[("database_name", Val::Text("app".into())), ("catalog_database_name", Val::Text("app".into()))],
    )
}

pub(in crate::registry::mssql) async fn bind_cached_record(
    row: NativeRow,
    authority_patch: &[(&str, Val)],
) -> Result<(CollectionDescription, ObjectDefinitionRecord)> {
    let before = replace(&app_authority("2020-01-01T06:02:00Z"), authority_patch);
    let after = replace(&app_authority("2020-01-01T06:02:01Z"), authority_patch);
    let binding = native::binding_row(row.clone());
    let replies = vec![
        Ok(vec![native::grant_platform()]),
        Ok(vec![before]),
        Ok(vec![native::pressure()]),
        Ok(vec![native::pressure()]),
        Ok(vec![binding]),
        Ok(vec![after]),
    ];
    let batches = vec![Ok(ReadBatch { rows: vec![native::with_role(&row, true)], complete: true })];
    let (driver, trace) =
        super::harness::streaming_provider("controlled-fixture.invalid", 1433, Some(1), replies, batches);
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::CachedDefinitions,
        ))),
        budget: bounded_budget(&CollectionBudget::default()),
    };
    let mut source = MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(&request))?;
    let outcome = async {
        let initial = source.describe().await?;
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::ObjectDefinitions, None).await?
        else {
            panic!("cached definition page")
        };
        assert!(next_cursor.is_none());
        let TelemetryRecord::ObjectDefinition(record) = &records[0] else { panic!("object definition") };
        let completed = initial.completed(source.finish().await?)?.unwrap();
        Ok((completed, record.clone()))
    }
    .await;
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    outcome
}

pub(super) async fn bind_cached_row(
    row: NativeRow,
    authority_patch: &[(&str, Val)],
) -> Result<(CollectionDescription, MssqlCachedDefinition)> {
    let (completed, record) = bind_cached_record(row, authority_patch).await?;
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlCachedDefinition(definition),
    )) = record.fact
    else {
        panic!("cached MSSQL definition")
    };
    Ok((completed, *definition))
}

pub(super) async fn bind_retained_row(
    row: NativeRow,
    budget: CollectionBudget,
) -> Result<(CollectionDescription, MssqlRetainedPlanDefinition)> {
    let binding = native::binding_row(row.clone());
    let replies = vec![
        Ok(vec![native::grant_platform()]),
        Ok(vec![app_authority("2020-01-01T06:02:00Z")]),
        Ok(vec![native::pressure()]),
        Ok(vec![native::feature(1, 1)]),
        Ok(vec![NativeRow::of(&[("value", Val::Int(1))])]),
        Ok(vec![native::pressure()]),
        Ok(vec![binding]),
        Ok(vec![app_authority("2020-01-01T06:02:01Z")]),
    ];
    let batches = vec![Ok(ReadBatch { rows: vec![native::with_role(&row, true)], complete: true })];
    let (driver, trace) =
        super::harness::streaming_provider("controlled-fixture.invalid", 1433, Some(1), replies, batches);
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::RetainedPlans),
        budget: bounded_budget(&budget),
    };
    let mut source = MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(&request))?;
    let outcome = async {
        let initial = source.describe().await?;
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::ObjectDefinitions, None).await?
        else {
            panic!("retained plan page")
        };
        assert!(next_cursor.is_none());
        let TelemetryRecord::ObjectDefinition(record) = &records[0] else { panic!("object definition") };
        let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlRetainedPlan(definition),
        )) = &record.fact
        else {
            panic!("retained MSSQL plan")
        };
        let definition = (**definition).clone();
        let completed = initial.completed(source.finish().await?)?.unwrap();
        Ok((completed, definition))
    }
    .await;
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    outcome
}

pub(super) async fn decode_cached_module(
    sql: &str,
    xml: &str,
    missing_module: bool,
) -> Result<(CollectionDescription, MssqlCachedDefinition)> {
    let mut row = native::module_row(sql, xml);
    if missing_module {
        row = replace(&row, &[("module_object_id", Val::Null)]);
    }
    bind_cached_row(row, &[]).await
}

pub(super) async fn decode_retained_module(
    sql: &str,
    xml: &str,
) -> Result<(CollectionDescription, MssqlRetainedPlanDefinition)> {
    bind_retained_row(native::module_row(sql, xml), CollectionBudget::default()).await
}

pub(super) fn retained_base_row() -> NativeRow {
    native::frame(CacheRead::RetainedPlans, None)
}

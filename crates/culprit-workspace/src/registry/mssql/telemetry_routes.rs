//! Composed telemetry-source and analysis tests driven through the installed SQL Server binding.
mod state;

use super::MssqlBinding;
use culprit_core::{
    EngineAccess, Error, ErrorCode, FileScope, MeasurementScope, Observation, ObservationBody, ResetMarker,
    SourceState, TelemetryProvider, engine_ids, telemetry::*,
};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{
    self, ReadTrace, ScriptError, database_context, instance_epoch, instance_metadata, instance_pressure, pool_member,
    replace,
};
use std::sync::Arc;

type Replies = Vec<std::result::Result<Vec<NativeRow>, ScriptError>>;

fn source(
    data: Replies,
    request: &CollectionRequest,
    generation: Option<u64>,
) -> (Box<dyn TelemetrySource>, Arc<ReadTrace>) {
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, generation, data).unwrap();
    (MssqlBinding(driver).telemetry_source(request).unwrap(), trace)
}

fn safety_source(
    data: Replies,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
    generation: Option<u64>,
) -> (Box<dyn TelemetrySource>, Arc<ReadTrace>) {
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, generation, data).unwrap();
    (MssqlBinding(driver).telemetry_source_for_safety(request, profile).unwrap(), trace)
}

async fn drain_stream(source: &mut dyn TelemetrySource, stream: TelemetryStream) -> Vec<TelemetryRecord> {
    let mut cursor = None;
    let mut records = Vec::new();
    loop {
        let CollectionRead::Page { records: page, next_cursor } =
            source.read_page(stream, cursor.as_deref()).await.unwrap()
        else {
            panic!("complete telemetry page");
        };
        records.extend(page);
        cursor = next_cursor;
        if cursor.is_none() {
            return records;
        }
    }
}

fn export_roundtrip(
    description: &CollectionDescription,
    observation_id: &str,
    record: TelemetryRecord,
) -> ExportedRecord {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&description.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: observation_id.into(), revision: None };
    let exported = ExportedRecord::new_in(description, &capture, record, owner).unwrap();
    let encoded = serde_json::to_vec(&exported).unwrap();
    assert_eq!(serde_json::from_slice::<ExportedRecord>(&encoded).unwrap(), exported);
    exported
}

fn builtin_baseline_admission(
    request: &CollectionRequest,
    active: impl Fn() -> bool + Send + Sync + 'static,
) -> SourceProfileAdmission {
    let registration = crate::registry::registration(engine_ids::MSSQL).unwrap();
    let recipe = registration.telemetry_recipes().iter().find(|recipe| recipe.accepts(request)).unwrap();
    let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else {
        panic!("expected builtin baseline recipe safety");
    };
    SourceProfileAdmission::for_builtin(
        digest(b"mssql-telemetry-routes-baseline"),
        *policy.clone(),
        None,
        request.budget.clone(),
        active,
    )
    .unwrap()
}

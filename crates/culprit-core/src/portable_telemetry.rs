//! Portable subset of `telemetry` compiled when the `telemetry` feature is disabled (WASM & leaf builds).
//! Contains zero `Observation`, zero `SourceObservation`, zero `TelemetryRecord`, and zero `TelemetrySource`.
use crate::{Error, Result, t};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[path = "telemetry/primitives.rs"]
mod primitives;
pub use primitives::*;

#[path = "telemetry/delivery.rs"]
mod delivery;
pub use delivery::*;

#[path = "telemetry/io.rs"]
mod io;
pub use io::*;

#[path = "telemetry/native_identity.rs"]
mod native_identity;
pub use native_identity::*;

#[path = "telemetry/target.rs"]
mod target;
pub use target::*;

#[path = "telemetry/source_partition.rs"]
mod source_partition;
pub use source_partition::*;

#[path = "telemetry/native_read_context.rs"]
mod native_read_context;
pub use native_read_context::*;

#[path = "telemetry/cached_statements.rs"]
mod cached_statements;
pub use cached_statements::*;

#[path = "telemetry/definitions.rs"]
mod definitions;
pub use definitions::*;

#[path = "telemetry/mssql/cached_definitions/module_parameters.rs"]
mod module_parameters;
pub use module_parameters::*;

#[path = "telemetry/mssql/cached_definitions/parameter_context.rs"]
mod parameter_context;
pub use parameter_context::*;

#[path = "telemetry/mssql/cached_definitions/type_schema.rs"]
mod type_schema;
pub use type_schema::*;

#[path = "telemetry/mssql/relational_input_proof.rs"]
mod relational_input_proof;
pub use relational_input_proof::*;

#[path = "telemetry/clickhouse/performance.rs"]
mod ch_perf;
pub use ch_perf::*;

#[path = "telemetry/clickhouse/plan_comparison.rs"]
mod ch_plan;
pub use ch_plan::*;

#[path = "telemetry/parallel_workers.rs"]
mod parallel_workers;
pub use parallel_workers::*;

#[path = "telemetry/mssql/indexes/indexed_views.rs"]
mod indexed_views;
pub use indexed_views::*;

#[path = "telemetry/retained_actual.rs"]
mod retained_actual;
pub use retained_actual::*;

#[path = "telemetry/native_failures/mssql.rs"]
mod mssql_events;
pub use mssql_events::*;

#[path = "telemetry/native_failures/postgres.rs"]
mod pg_failures;
pub use pg_failures::*;

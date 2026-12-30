//! Supported retained OOM snapshots. This DMV is unsupported on boxed SQL Server even when its object exists.
//! Native row positions belong to this capture, not to a persistent event feed. Event time has no established
//! offset; native causes are heuristic and the diagnostic factor identifies no responsible query.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-out-of-memory-events
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    capture_recipes::{CaptureLimit, limits},
    dataset::DatabaseAnalysis,
    memory_failures::{
        Availability, MssqlOutOfMemoryObservation, NATIVE_ROWS, PLATFORM_SQL, history_sql, qualify_read_error,
    },
    platform::{ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE},
    reads::{
        Asked, Cost, DatasetRead, DeclaredRecipe, Found, PointRead, Process, Proof, ReadId, ReadRow, Recipe, Repeats,
        Saved, Shared, Texts, WithoutRights,
    },
    rights,
    row::{integer, invalid_data},
    safety::{Admission, DeclaredSql, Owner},
    session::{ReadError, SqlServerSession},
    sql_parameter::SqlParameter,
};
use culprit_model::{Error, ErrorCode, MeasurementScope, Result, SharedResourceKind, derived_diagnosis::EvidenceUse};
use culprit_protocol::{CollectionStop, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

impl ReadRow for MssqlOutOfMemoryObservation {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: MeasurementScope = MeasurementScope::Server;
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

/// What a server or an elastic pool kept about the times when it ran out of memory.
pub struct MemoryFailures;

impl DeclaredRecipe for MemoryFailures {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.memory-failures"),
        version: 4,
        purpose: RecipePurpose::Baseline,
        subjects: &[
            RecipeSubject::Shared(SharedResourceKind::Instance),
            RecipeSubject::Shared(SharedResourceKind::Pool),
        ],
        editions: &[ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE],
        rights: rights::MEMORY_FAILURES,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(limits::memory_failure),
        cost: Cost::Unmeasured("only Azure SQL Database answers it"),
        repeats: Repeats::EverySeconds(300),
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::Instance, Owner::Pool]),
            statements: |_, _| Ok(vec![PLATFORM_SQL.to_owned(), history_sql()]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![vec![(&[super::NATIVE_OBJECT], vec![fixture::row()])]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "oom_cause_desc": "QUERY_MEMORY_GRANTS",
            "committed_memory_mb": 950,
            "committed_memory_target_mb": 900,
        })
    }
}

impl DatasetRead for MemoryFailures {
    type Row = MssqlOutOfMemoryObservation;
    const SAVED: Saved = Saved {
        source: crate::read_sources::resources::MEMORY_FAILURES.id,
        capture: "shared-memory-failure-state",
        process: Process::IfKnown,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

#[async_trait::async_trait]
impl PointRead for MemoryFailures {
    const PROOF: Proof = Proof::Server;
    async fn rows<S: SqlServerSession>(
        io: &mut S,
        asked: &Asked<'_>,
    ) -> Result<Option<Found<MssqlOutOfMemoryObservation>>> {
        // Only Azure SQL Database has elastic pools, so the edition is known.
        if !asked.is_a_pool() && !keeps_events(io).await? {
            return Ok(None);
        }
        Ok(Some(events(io, asked.limit()).await?.into()))
    }
}

/// Whether this product keeps them. SQL Server has the view and no support for it, so nothing else is tried there.
async fn keeps_events(reader: &mut impl SqlServerSession) -> Result<bool> {
    let platform = reader.query(PLATFORM_SQL, vec![], 1).await.map_err(ReadError::into_error)?;
    let [platform] = platform.as_slice() else { return Err(invalid_data()) };
    match Availability::from_edition(integer(platform, "edition")?) {
        Availability::ManagedInstance | Availability::AzureDatabase => Ok(true),
        Availability::Boxed => Ok(false),
        Availability::Unsupported => {
            Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))
        }
    }
}

/// None is a known unsupported boxed SQL Server product. Other failures retain their native error; no fallback.
pub async fn read(
    reader: &mut impl SqlServerSession,
    limit: usize,
) -> Result<Option<Vec<MssqlOutOfMemoryObservation>>> {
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    if keeps_events(reader).await? { events(reader, limit).await.map(Some) } else { Ok(None) }
}

async fn events(reader: &mut impl SqlServerSession, limit: usize) -> Result<Vec<MssqlOutOfMemoryObservation>> {
    let limit = limit.min(NATIVE_ROWS);
    let rows = reader
        .query(&history_sql(), vec![SqlParameter::Integer((limit + 1) as i64)], limit + 1)
        .await
        .map_err(|error| qualify_read_error(error.into_error()))?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    rows.iter().enumerate().map(|(position, row)| MssqlOutOfMemoryObservation::decode(row, position)).collect()
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;

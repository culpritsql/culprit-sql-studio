//! The populations of one full-text index, as the server runs them now. It never starts an indexing, scans user data or
//! walks the ranges of a population.
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
mod sql;

#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::{Answers, WITHOUT_RIGHT};
use crate::{
    activity::reads::ActivityContext,
    capture_recipes::CaptureLimit,
    dataset::DatabaseAnalysis,
    instance,
    local_source::Detail,
    operations::full_text_populations::{
        MAX_FULL_TEXT_POPULATIONS, MSSQL_FULL_TEXT_POPULATIONS_SOURCE, MssqlFullTextPopulation,
        MssqlFullTextPopulationMetadata, MssqlFullTextPopulationTarget,
    },
    platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
    reads::{
        Answer, AskedAbout, Captured, Cost, DatasetRead, DeclaredRecipe, OnStandby, Process, ReadId, Recipe, Repeats,
        Saved, SelectedRead, WithoutRights,
    },
    rights,
    row::{NativeRow, Val, integer, invalid_data, optional_boolean, optional_code, optional_text, text},
    safety::{Admission, DeclaredSql, snapshot},
    session::{ReadError, SqlServerSession},
    sql_parameter::SqlParameter,
    sql_time::native_time,
};
use culprit_model::{
    Error, ErrorCode, Result, SourceFailure, StateSourceCoverage, coverage::SourcePart, derived_diagnosis::EvidenceUse,
    time::canonical_time,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse,
};

// The proof 3, the load 1, the populations 1, the clock 1, and at the end the index 1 and the proof 3. One is spare.
const QUERIES: u32 = 11;

fn limits(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_FULL_TEXT_POPULATIONS),
        page_rows: requested.page_rows.min(16),
        page_bytes: requested.page_bytes.min(64 * 1024),
        total_bytes: requested.total_bytes.min(256 * 1024),
        max_pages: requested.max_pages.min(64),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}

/// What the server does now to fill a full-text index.
pub struct FullTextPopulations;

impl DeclaredRecipe for FullTextPopulations {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.full-text-populations"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::SERVER_STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::Source(limits),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(snapshot::admitted(templates())),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![vec![
            (&["sys.dm_fts_index_population"], vec![fixture::row()]),
            (&[WITHOUT_RIGHT, "sys.dm_fts_index_population"], vec![fixture::refused_row()]),
            (&["sys.fulltext_indexes"], vec![fixture::row()]),
        ]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "population_type_description": "Full population",
            "range_count": 4,
            "completed_range_count": 2,
        })
    }
}

impl DatasetRead for FullTextPopulations {
    type Row = MssqlFullTextPopulation;
    const SAVED: Saved = Saved {
        source: MSSQL_FULL_TEXT_POPULATIONS_SOURCE,
        capture: MSSQL_FULL_TEXT_POPULATIONS_SOURCE,
        process: Process::Required,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Report);
}

#[async_trait::async_trait]
impl SelectedRead for FullTextPopulations {
    type State = MssqlFullTextPopulationMetadata;
    type Found = Populations;

    fn supports(server: &ActivityContext) -> Result<bool> {
        const WITH_STATUS: u32 = 11;
        let azure = server.edition == ENGINE_EDITION_AZURE_SQL_DATABASE;
        Ok(server.major >= WITH_STATUS && (azure || instance::supports_profile(server.edition, server.major)))
    }

    async fn look<S: SqlServerSession>(
        io: &mut S,
        asked: &AskedAbout<'_, MssqlFullTextPopulationTarget>,
    ) -> Result<(MssqlFullTextPopulationMetadata, Populations)> {
        asked.admit_load(io).await?;
        read(io, asked.target, asked.limit, StatePermission::of(&asked.owner.activity)).await
    }

    /// The index has to be the same one. Its table can have another name by now.
    async fn look_again<S: SqlServerSession>(
        io: &mut S,
        asked: &AskedAbout<'_, MssqlFullTextPopulationTarget>,
        _: &MssqlFullTextPopulationMetadata,
    ) -> Result<Option<String>> {
        Ok(Some(target(io, asked.target).await?.observed_at))
    }

    fn answer(
        found: Populations,
        index: &MssqlFullTextPopulationMetadata,
        asked: &AskedAbout<'_, MssqlFullTextPopulationTarget>,
        context: &NativeReadContext,
    ) -> Result<Answer<Self>> {
        let rows = found.rows(context, asked.target, index)?;
        Ok(Answer { seen: Box::new(index.clone()), coverage: found.coverage, rows })
    }

    fn fits_capture(Captured { seen, coverage, bounds, .. }: &Captured<'_, Self>) -> bool {
        seen.is_valid() && bounds.contains(&seen.observed_at) && coverage.records <= MAX_FULL_TEXT_POPULATIONS
    }

    fn fits_row(
        population: &MssqlFullTextPopulation,
        Captured { target, seen, coverage, .. }: &Captured<'_, Self>,
        context: &NativeReadContext,
    ) -> bool {
        population.is_valid()
            && population.position <= coverage.records
            && population.target == **target
            && population.observed_at == seen.observed_at
            && population.context == *context
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded_target() -> MssqlFullTextPopulationTarget {
        fixture::selection()
    }
}

const RUNTIME_FIELDS: &[&str] = &[
    "population_database_id",
    "population_table_id",
    "population_catalog_id",
    "population_type",
    "population_type_description",
    "status",
    "status_description",
    "completion_type",
    "completion_type_description",
    "queued_population_type",
    "queued_population_type_description",
    "is_clustered_index_scan",
    "range_count",
    "completed_range_count",
    "outstanding_batch_count",
    "started_without_offset",
];

/// How the login may read the populations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatePermission {
    ServerState,
    ServerPerformanceState,
    AzureDatabase,
}

impl StatePermission {
    fn of(server: &ActivityContext) -> Self {
        const WITH_PERFORMANCE_STATE: u32 = 16;
        if server.edition == ENGINE_EDITION_AZURE_SQL_DATABASE {
            Self::AzureDatabase
        } else if server.major >= WITH_PERFORMANCE_STATE {
            Self::ServerPerformanceState
        } else {
            Self::ServerState
        }
    }
}

fn templates() -> Vec<String> {
    let permissions =
        [StatePermission::ServerState, StatePermission::ServerPerformanceState, StatePermission::AzureDatabase];
    std::iter::once(sql::target()).chain(permissions.map(sql::populations)).collect()
}

fn parameters(target: &MssqlFullTextPopulationTarget, limit: u32) -> Vec<SqlParameter> {
    vec![
        SqlParameter::Integer(i64::from(limit) + 1),
        SqlParameter::Integer(i64::from(target.table.object_id)),
        SqlParameter::Integer(i64::from(target.catalog_id)),
        SqlParameter::Integer(i64::from(target.unique_index_id)),
    ]
}

pub async fn target(
    reader: &mut impl SqlServerSession,
    target: &MssqlFullTextPopulationTarget,
) -> Result<MssqlFullTextPopulationMetadata> {
    let rows = reader.query(&sql::target(), parameters(target, 1), 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(CollectionStop::SourceUnavailable.error()) };
    decode_index(row, target)
}

fn decode_index(row: &NativeRow, target: &MssqlFullTextPopulationTarget) -> Result<MssqlFullTextPopulationMetadata> {
    if integer(row, "database_id")? != i64::from(target.table.database_id)
        || integer(row, "object_id")? != i64::from(target.table.object_id)
        || integer(row, "catalog_id")? != i64::from(target.catalog_id)
        || integer(row, "unique_index_id")? != i64::from(target.unique_index_id)
        || native_time(&text(row, "created_without_offset")?)? != native_time(&target.table.created_without_offset)?
        || native_time(&text(row, "modified_without_offset")?)? != native_time(&target.table_modified_without_offset)?
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    match optional_boolean(row, "can_view_definition")? {
        Some(true) => {}
        Some(false) => {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                culprit_model::t!("provider.mssql.columnstore_rowgroups.view_definition"),
            ));
        }
        None => return Err(CollectionStop::SourceUnavailable.error()),
    }
    let metadata = MssqlFullTextPopulationMetadata {
        observed_at: canonical_time(&text(row, "observed_at")?)?,
        schema: optional_text(row, "schema_name")?,
        table: optional_text(row, "table_name")?,
    };
    if !metadata.is_valid() {
        return Err(invalid_data());
    }
    Ok(metadata)
}

/// The populations before the end of their capture is known.
pub struct Populations {
    coverage: StateSourceCoverage,
    rows: Vec<NativeRow>,
}

async fn read(
    reader: &mut impl SqlServerSession,
    target: &MssqlFullTextPopulationTarget,
    limit: u32,
    permission: StatePermission,
) -> Result<(MssqlFullTextPopulationMetadata, Populations)> {
    let rows = reader
        .query(&sql::populations(permission), parameters(target, limit), limit as usize + 1)
        .await
        .map_err(ReadError::into_error)?;
    let first = rows.first().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
    let index = decode_index(first, target)?;
    let permission = optional_boolean(first, "can_read_state")?;
    let layout = optional_boolean(first, "layout_available")?;
    let available = permission == Some(true) && layout == Some(true);
    let mut output = Vec::new();
    for (position, row) in rows.iter().enumerate() {
        if decode_index(row, target)? != index
            || optional_boolean(row, "can_read_state")? != permission
            || optional_boolean(row, "layout_available")? != layout
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let present = integer(row, "population_present")?;
        if present == 0 {
            if rows.len() != 1
                || !RUNTIME_FIELDS.iter().all(|name| {
                    match row.columns().find(|(field, _)| field == name).map(|(_, value)| value) {
                        Some(Val::Null) => true,
                        None => !available,
                        _ => false,
                    }
                })
            {
                return Err(invalid_data());
            }
            continue;
        }
        if present != 1 || !available {
            return Err(invalid_data());
        }
        if integer(row, "population_database_id")? != i64::from(target.table.database_id)
            || integer(row, "population_table_id")? != i64::from(target.table.object_id)
            || integer(row, "population_catalog_id")? != i64::from(target.catalog_id)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        // The lookahead is not published, but its native target is still checked.
        if position >= limit as usize {
            continue;
        }
        output.push(row.clone());
    }
    let complete = rows.len() <= limit as usize;
    let mut coverage = match (permission, layout) {
        (Some(false), _) => StateSourceCoverage::unavailable(
            MSSQL_FULL_TEXT_POPULATIONS_SOURCE.into(),
            SourceFailure::missing(rights::SERVER_STATE.named),
            None,
        ),
        (_, Some(false)) => {
            StateSourceCoverage::unavailable(MSSQL_FULL_TEXT_POPULATIONS_SOURCE.into(), ErrorCode::Unsupported, None)
        }
        (Some(true), Some(true)) => {
            StateSourceCoverage::collected(MSSQL_FULL_TEXT_POPULATIONS_SOURCE.into(), output.len() as u32)
        }
        _ => StateSourceCoverage::unavailable(
            MSSQL_FULL_TEXT_POPULATIONS_SOURCE.into(),
            CollectionStop::SourceUnavailable.error().code,
            Some(CollectionStop::SourceUnavailable),
        ),
    };
    if !complete {
        coverage = coverage.with_part(Some(SourcePart::FirstRows { of: None }));
    }
    Ok((index, Populations { coverage, rows: output }))
}

impl Populations {
    fn rows(
        &self,
        context: &NativeReadContext,
        target: &MssqlFullTextPopulationTarget,
        index: &MssqlFullTextPopulationMetadata,
    ) -> Result<Vec<MssqlFullTextPopulation>> {
        self.rows
            .iter()
            .enumerate()
            .map(|(before, row)| {
                let number = |name| optional_code::<u32>(row, name);
                let code = |name| optional_code::<i32>(row, name);
                let point = MssqlFullTextPopulation {
                    context: context.clone(),
                    target: target.clone(),
                    observed_at: index.observed_at.clone(),
                    position: before as u32 + 1,
                    population_type: code("population_type")?,
                    population_type_description: optional_text(row, "population_type_description")?,
                    status: code("status")?,
                    status_description: optional_text(row, "status_description")?,
                    completion_type: code("completion_type")?,
                    completion_type_description: optional_text(row, "completion_type_description")?,
                    queued_population_type: code("queued_population_type")?,
                    queued_population_type_description: optional_text(row, "queued_population_type_description")?,
                    clustered_index_scan: optional_boolean(row, "is_clustered_index_scan")?,
                    range_count: number("range_count")?,
                    completed_range_count: number("completed_range_count")?,
                    outstanding_batch_count: number("outstanding_batch_count")?,
                    started_without_offset: optional_text(row, "started_without_offset")?,
                };
                if !point.is_valid() {
                    return Err(invalid_data());
                }
                Ok(point)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;

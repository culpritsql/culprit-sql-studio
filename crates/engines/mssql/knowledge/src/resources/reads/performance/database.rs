//! One explicit selected population shares the native counter decoder and held source; names alone grant nothing.
use super::*;
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::dataset::{MssqlDataset, PlainSubject, SAMPLES, Unscoped, UnscopedRead};
use crate::local_point::database_counter_budget;
use crate::local_source::Context;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, OnStandby, OwnRead, ReadId, Recipe, Repeats,
    WithoutRights,
};
use crate::resources::COUNTER_COLUMNS;
use crate::resources::performance::{
    DATABASE_PERFORMANCE_COUNTER_PROFILE, DATABASE_PERFORMANCE_NAME_PROPERTY, DATABASE_PERFORMANCE_NAME_UNITS,
    PERFORMANCE_COUNTER_CLOCK_PROPERTY, PERFORMANCE_COUNTER_PROFILE_PROPERTY, PERFORMANCE_COUNTER_ROWS_PROPERTY,
    database_performance_name_is_admissible,
};
use crate::row::NativeRow;
use crate::row::{integer, optional_integer, optional_text, text};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::native_time;
use culprit_model::ObservationBounds;
use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_model::native_counters::NativeCounterSet;
use culprit_model::time::canonical_time;
use culprit_protocol::{DatasetFields, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
use std::collections::BTreeMap;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

/// The performance counters of one database.
pub struct DatabasePerformanceCounters;

impl DeclaredRecipe for DatabasePerformanceCounters {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.database-performance-counters"),
        version: 5,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: crate::platform::BOXED_EDITIONS,
        rights: crate::rights::COUNTERS_BY_NAME,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Inclusive(database_counter_budget),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::LocalDatabase]),
            statements: |_, _| Ok(vec![query(PROFILE.database_field_ids.len() + 1)?]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![vec![(&["sys.dm_os_performance_counters"], fixture::recorded())]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "native_name": "Log Bytes Flushed/sec",
            "native_object": "SQLServer:Databases",
            "native_instance": "shop",
        })
    }
}

impl OwnRead for DatabasePerformanceCounters {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::DatabasePerformanceCounters));
    const SOURCES: &'static [&'static str] = &[crate::read_sources::resources::PERFORMANCE_COUNTERS.id];
    const READER: Reader = Reader::LocalPoint;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for DatabasePerformanceCounters {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::Refused),
        answered_by: None,
        read_by: ScanUse::EvidenceOnly(EvidenceUse::Report),
    };
}

/// The counters of two databases can be mixed up only if both names look the same as a counter writes them: without blanks
/// at the end, and cut to what surely fits. `Shop_Archive` isn't one of the names that `Shop` can be mixed up with.
pub fn query(limit: usize) -> Result<String> {
    let profile = &PROFILE;
    let whole = DATABASE_PERFORMANCE_NAME_UNITS - 1;
    let counters =
        profile.database_fields().map(|field| format!("N'{}'", field.native_name)).collect::<Vec<_>>().join(",");
    Ok(format!(
        r#"DECLARE /* culprit */ @counter_observed_at datetime2(7)=SYSUTCDATETIME(),
 @selected_id int=DB_ID(),@selected_name sysname=DB_NAME(),
 @updateability nvarchar(60)=CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),N'Updateability')),
 @catalog_visible int=HAS_PERMS_BY_NAME(NULL,NULL,N'VIEW ANY DATABASE'),@catalog_matches int;
SELECT /* culprit */ @catalog_matches=COUNT(*) FROM (
 SELECT TOP (2) d.database_id FROM sys.databases d
 WHERE CONVERT(varbinary(256),RTRIM(CONVERT(nvarchar({whole}),d.name)))=CONVERT(varbinary(256),@selected_name)
) AS possible_names;
SELECT /* culprit */ @selected_id AS selected_database_id,@selected_name AS selected_database,
 @updateability AS updateability,@catalog_visible AS catalog_visible,@catalog_matches AS catalog_matches,
 CONVERT(varchar(40),CAST(d.create_date AS datetime2),126) AS database_created,
 CONVERT(varchar(36),r.database_guid) AS database_guid,CONVERT(varchar(36),r.recovery_fork_guid) AS recovery_fork_guid,
 CONVERT(varchar(36),f.file_guid) AS database_file_guid,
 CONVERT(varchar(40),@counter_observed_at,127)+N'Z' AS counter_observed_at,c.*
FROM sys.databases d
LEFT JOIN sys.database_recovery_status r ON r.database_id=d.database_id
LEFT JOIN sys.database_files f ON f.file_id=1
OUTER APPLY (
 SELECT TOP ({limit}) {COUNTER_COLUMNS}
 FROM sys.dm_os_performance_counters
 WHERE @catalog_visible=1 AND @catalog_matches=1
 AND RTRIM(object_name) LIKE N'%:Databases' AND counter_name IN({counters})
 AND CONVERT(varbinary(256),RTRIM(instance_name))=CONVERT(varbinary(256),@selected_name)
) c
WHERE d.database_id=@selected_id AND @selected_id=@P1 OPTION(MAXDOP 1,LOOP JOIN)"#
    ))
}

pub async fn read_current<R: SqlServerSession>(
    reader: &mut R,
    limit: usize,
    owner: &Context,
) -> Result<PerformanceRead> {
    require_owner(owner)?;
    require_connection(reader, owner)?;
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let maximum = PROFILE.database_field_ids.len();
    let limit = limit.min(maximum);
    let rows = reader
        .query(&query(limit + 1)?, vec![SqlParameter::Integer(i64::from(owner.database_id))], limit + 1)
        .await
        .map_err(ReadError::into_error)?;
    require_connection(reader, owner)?;
    require_frame(&rows, owner)?;
    super::decode(&rows, limit, Population::Database(owner))
}
fn require_owner(owner: &Context) -> Result<()> {
    if !owner.activity.version()?.supports_database_performance_counters() {
        return Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ));
    }
    owner.require_run()?;
    if owner.connection_generation().is_none_or(|generation| generation == 0)
        || !database_performance_name_is_admissible(&owner.activity.database.database)
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    Ok(())
}
fn require_connection(reader: &impl SqlServerSession, owner: &Context) -> Result<()> {
    if reader.connection_generation() != owner.connection_generation() {
        Err(CollectionStop::SourceChanged.error())
    } else {
        Ok(())
    }
}
fn require_frame(rows: &[NativeRow], owner: &Context) -> Result<()> {
    if rows.is_empty() {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let mut at = None;
    for row in rows {
        crate::plan_cache::reads::cached_statements::acquisition_frame::require_role(row, owner.activity.writable)?;
        if integer(row, "selected_database_id")? != i64::from(owner.database_id)
            || text(row, "selected_database")? != owner.activity.database.database
            || native_time(&text(row, "database_created")?)? != owner.database_created
            || optional_text(row, "database_guid")? != owner.database_guid
            || optional_text(row, "recovery_fork_guid")? != owner.recovery_fork_guid
            || optional_text(row, "database_file_guid")? != owner.database_file_guid
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        match optional_integer(row, "catalog_visible")? {
            Some(1) => {}
            Some(0) => {
                return Err(culprit_model::Error::new(
                    culprit_model::ErrorCode::PermissionDenied,
                    culprit_model::t!("view.performance_counters.summary.unavailable"),
                ));
            }
            None => return Err(CollectionStop::SourceUnavailable.error()),
            _ => return Err(invalid_data()),
        }
        if integer(row, "catalog_matches").ok() != Some(1) {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let instant = canonical_time(&text(row, "counter_observed_at")?)?;
        if ObservationBounds::new(&owner.activity.at, &instant).is_none()
            || at.as_ref().is_some_and(|before| before != &instant)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        at = Some(instant);
        if optional_text(row, "native_object")?.is_none() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
    }
    Ok(())
}
pub(super) fn captured(
    rows: &[NativeRow],
    counters: Vec<NativeCounterSample>,
    owner: &Context,
) -> Result<PerformanceRead> {
    let sample = NativeCounterSet {
        identity: owner.native_identity()?,
        scope: MeasurementScope::Database,
        counters,
        ratios: vec![],
        ratio_gaps: vec![],
        properties: BTreeMap::from([
            (PERFORMANCE_COUNTER_PROFILE_PROPERTY.into(), DATABASE_PERFORMANCE_COUNTER_PROFILE.into()),
            (DATABASE_PERFORMANCE_NAME_PROPERTY.into(), text(&rows[0], "selected_database")?),
            (PERFORMANCE_COUNTER_CLOCK_PROPERTY.into(), canonical_time(&text(&rows[0], "counter_observed_at")?)?),
            (PERFORMANCE_COUNTER_ROWS_PROPERTY.into(), rows.len().to_string()),
            ("catalog_visibility".into(), "complete".into()),
            ("catalog_name_matches".into(), "1".into()),
        ]),
    };
    PROFILE.validate(&sample)?;
    Ok(PerformanceRead {
        sample,
        native_rows: rows.len(),
        resource_governor: Vec::new(),
        resource_governor_complete: true,
        resource_governor_left_out: 0,
    })
}

#[cfg(test)]
mod tests;

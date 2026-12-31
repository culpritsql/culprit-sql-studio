//! Native setting families own queries and interpretation once; app and export project the same observations.
pub mod capture;
use crate::capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses};
use crate::catalog::database_properties::DatabasePropertiesObservation;
use crate::catalog::settings::{SettingRow, SettingsCatalog};
use crate::dataset::PlainSubject;
use crate::query_store::options::OptionNature;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{Cost, DeclaredRecipe, OnStandby, OwnRead, ReadId, Recipe, Repeats, WithoutRights};
use crate::rights;
use crate::row::{NativeRow, Val, invalid_data, optional_text, text};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::Result;
use culprit_protocol::{CollectionStop, DatasetFields, RecipePurpose, recipes::RecipeSubject};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod frame;

const SCOPED: &str = r#"c.*, CONVERT(nvarchar(128),c.value) AS value_text,
 CONVERT(nvarchar(128),c.value_for_secondary) AS secondary_value_text FROM sys.database_scoped_configurations c
 OPTION(MAXDOP 1)"#;
const SERVER: &str = r#"name, CONVERT(nvarchar(128),value) AS value,
 CONVERT(nvarchar(128),value_in_use) AS value_in_use FROM sys.configurations
 WHERE name IN ('cost threshold for parallelism','max degree of parallelism','optimize for ad hoc workloads','max server memory (MB)')
 OPTION(MAXDOP 1)"#;

/// How the server, the database and its Query Store are set.
pub struct Settings;

impl DeclaredRecipe for Settings {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.settings"),
        version: 9,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Inclusive(crate::catalog::settings::bounded_budget),
        // The highest number of the measured releases, at any size.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(455),
            log_writes: AtMost(5_206),
            memory_grants: AtMost(5_464),
            ..Uses::UNMEASURED
        }),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::LocalDatabase]),
            statements: |_, _| Ok(statements()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![fixture::recorded()]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "compatibility_level", "value": "160" })
    }
}

impl OwnRead for Settings {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Settings);
    const SOURCES: &'static [&'static str] = &[
        crate::sources::DATABASE_SETTINGS.name,
        crate::sources::SCOPED_SETTINGS.name,
        crate::sources::SERVER_SETTINGS.name,
        crate::sources::QUERY_STORE_SETTINGS.name,
    ];
    const READER: Reader = Reader::Settings;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

/// Azure SQL Database has no settings of a server, and its rows need no frame that names their database.
fn statements() -> Vec<String> {
    let azure = Kind::ALL.into_iter().filter(|kind| *kind != Kind::Server).map(|kind| query(kind, ""));
    Kind::ALL.map(current_query).into_iter().chain(azure).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Database,
    Scoped,
    Server,
    QueryStore,
}
pub const MAX_SETTINGS_PER_SOURCE: usize = 4096;
impl Kind {
    pub const ALL: [Self; 4] = [Self::Database, Self::Scoped, Self::Server, Self::QueryStore];
    pub fn source(self) -> &'static culprit_model::Source {
        use crate::sources;
        match self {
            Self::Database => &sources::DATABASE_SETTINGS,
            Self::Scoped => &sources::SCOPED_SETTINGS,
            Self::Server => &sources::SERVER_SETTINGS,
            Self::QueryStore => &sources::QUERY_STORE_SETTINGS,
        }
    }
    pub fn catalog(self) -> SettingsCatalog {
        match self {
            Self::Database => SettingsCatalog::Database,
            Self::Scoped => SettingsCatalog::Scoped,
            Self::Server => SettingsCatalog::Server,
            Self::QueryStore => SettingsCatalog::QueryStore,
        }
    }
}
pub(crate) fn current_query(kind: Kind) -> String {
    frame::statement(&query(kind, frame::COLUMNS))
}

pub fn query(kind: Kind, context_columns: &str) -> String {
    match kind {
        Kind::Database => crate::catalog::reads::database_properties::query_with_context(
            context_columns,
            if context_columns.is_empty() { "" } else { frame::EXECUTION_PARAMETERS },
        ),
        Kind::Scoped => format!("SELECT {context_columns}{SCOPED}"),
        Kind::Server => format!("SELECT {context_columns}{SERVER}"),
        Kind::QueryStore => crate::query_store::reads::catalog_sql::options_with_context(
            context_columns,
            if context_columns.is_empty() { "" } else { frame::EXECUTION_PARAMETERS },
        ),
    }
}

fn scalar(value: &Val) -> Result<Option<String>> {
    Ok(match value {
        Val::Null => None,
        Val::Int(value) => Some(value.to_string()),
        Val::Bool(value) => Some(u8::from(*value).to_string()),
        Val::Float(value) if value.is_finite() => Some(value.to_string()),
        Val::Text(value) => Some(value.clone()),
        Val::Bytes(value) => Some(crate::row::hex(value)),
        _ => return Err(invalid_data()),
    })
}
pub fn query_store_options(row: &crate::row::NativeRow) -> Result<Vec<SettingRow>> {
    let values = crate::query_store::options::fields()
        .map(|(name, nature)| {
            let mut columns = row.columns().filter(|(column, _)| *column == name);
            let (_, value) = columns.next().ok_or_else(invalid_data)?;
            if columns.next().is_some() {
                return Err(invalid_data());
            }
            Ok(SettingRow::new(SettingsCatalog::QueryStore, name.into(), nature, scalar(value)?))
        })
        .collect::<Result<_>>()?;
    ordered(values)
}
#[cfg(any(test, feature = "native-test-support"))]
pub async fn read<R: SqlServerSession>(reader: &mut R, kind: Kind, limit: usize) -> Result<Vec<SettingRow>> {
    Ok(read_family(reader, kind, limit, None).await?.values)
}
#[cfg(any(test, feature = "native-test-support"))]
pub async fn read_current<R: SqlServerSession>(
    reader: &mut R,
    kind: Kind,
    limit: usize,
    owner: &crate::local_source::Context,
) -> Result<Vec<SettingRow>> {
    Ok(read_family(reader, kind, limit, Some(owner)).await?.values)
}

/// A readable replica works by its own value of a scoped setting, or by the primary's if it has none.
/// https://learn.microsoft.com/sql/relational-databases/system-catalog-views/sys-database-scoped-configurations-transact-sql
pub fn settle_for_replica(rows: &mut [SettingRow]) {
    for row in rows.iter_mut().filter(|row| row.catalog == SettingsCatalog::Scoped) {
        row.value_in_use = row.value_for_secondary.clone().or_else(|| row.value.clone());
    }
}

pub struct FamilyRead {
    pub values: Vec<SettingRow>,
    pub properties: Option<DatabasePropertiesObservation>,
}
pub async fn read_family<R: SqlServerSession>(
    reader: &mut R,
    kind: Kind,
    limit: usize,
    owner: Option<&crate::local_source::Context>,
) -> Result<FamilyRead> {
    if kind == Kind::Database {
        let read = match owner {
            None => crate::catalog::reads::database_properties::read(reader).await?,
            Some(owner) => {
                let rows = frame::read(reader, &query(kind, frame::COLUMNS), 2, owner).await?;
                crate::catalog::reads::database_properties::decode_read(&rows)?
            }
        };
        let point = read.properties?;
        if owner.is_some_and(|owner| {
            point.native_database_id != owner.database_id.to_string()
                || point.database != owner.activity.database.database
                || point.writable().is_some_and(|writable| Some(writable) != owner.activity.writable)
        }) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let values = database_settings(&point)?;
        if values.len() > limit {
            return Err(CollectionStop::RowLimit.error());
        }
        return Ok(FamilyRead { values, properties: Some(point) });
    }
    let rows = match owner {
        Some(owner) => frame::read(reader, &query(kind, frame::COLUMNS), limit.saturating_add(1), owner).await?,
        None => reader.query(&query(kind, ""), vec![], limit.saturating_add(1)).await.map_err(ReadError::into_error)?,
    };
    let values = match kind {
        Kind::Database => return Err(invalid_data()),
        Kind::QueryStore => {
            let [row] = rows.as_slice() else { return Err(invalid_data()) };
            query_store_options(row)?
        }
        Kind::Scoped | Kind::Server => {
            rows.iter().map(|row| named_row(row, kind, reader.engine().spec())).collect::<Result<_>>()?
        }
    };
    if values.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    Ok(FamilyRead { values: ordered(values)?, properties: None })
}

fn database_settings(point: &DatabasePropertiesObservation) -> Result<Vec<SettingRow>> {
    let bit = |value: Option<bool>| value.map(|value| u8::from(value).to_string());
    let configuration = OptionNature::Configuration;
    let state = OptionNature::State;
    ordered(
        [
            ("compatibility_level", point.compatibility_level.map(|value| value.to_string()), configuration),
            ("is_read_committed_snapshot_on", bit(point.read_committed_snapshot), configuration),
            ("snapshot_isolation_state_desc", point.snapshot_isolation.description.clone(), state),
            ("is_auto_shrink_on", bit(point.auto_shrink), configuration),
            ("is_broker_enabled", bit(point.broker_enabled), configuration),
            ("is_in_standby", bit(point.in_standby), state),
            ("delayed_durability_desc", point.delayed_durability.description.clone(), configuration),
            ("containment_desc", point.containment.description.clone(), configuration),
            ("is_encrypted", bit(point.encrypted), configuration),
            ("is_ledger_on", bit(point.ledger_enabled), configuration),
            ("is_change_feed_enabled", bit(point.change_feed_enabled), configuration),
            ("is_published", bit(point.published), state),
            ("is_subscribed", bit(point.subscribed), state),
            ("is_merge_published", bit(point.merge_published), state),
            ("is_distributor", bit(point.distributor), state),
            ("is_accelerated_database_recovery_on", bit(point.accelerated_recovery_enabled), configuration),
            ("is_auto_create_stats_on", bit(point.auto_create_statistics), configuration),
            ("is_auto_update_stats_on", bit(point.auto_update_statistics), configuration),
            ("is_auto_update_stats_async_on", bit(point.auto_update_statistics_async), configuration),
            ("is_parameterization_forced", bit(point.forced_parameterization), configuration),
            ("is_query_store_on", bit(point.query_store_enabled), state),
            ("page_verify_option_desc", point.page_verify.description.clone(), configuration),
            ("recovery_model_desc", point.recovery_model.description.clone(), configuration),
            (
                "target_recovery_time_in_seconds",
                point.target_recovery_time_seconds.map(|value| value.to_string()),
                configuration,
            ),
        ]
        .into_iter()
        .map(|(name, value, nature)| SettingRow::new(SettingsCatalog::Database, name.into(), nature, value))
        .collect(),
    )
}
fn named_row(row: &NativeRow, kind: Kind, profile: &culprit_model::Profile) -> Result<SettingRow> {
    let field = if kind == Kind::Scoped { "value_text" } else { "value" };
    let mut value =
        SettingRow::new(kind.catalog(), text(row, "name")?, OptionNature::Configuration, optional_text(row, field)?);
    if kind == Kind::Scoped {
        value.value_for_secondary = optional_text(row, "secondary_value_text")?;
        value.native_is_default = native_default_flag(row)?;
    } else {
        value.value_in_use = optional_text(row, "value_in_use")?;
        value.engine_default = profile.default_setting_value(&value.name).map(str::to_owned);
    }
    Ok(value)
}
fn native_default_flag(row: &NativeRow) -> Result<Option<bool>> {
    if row.columns().any(|(name, _)| name == "is_value_default") {
        crate::row::optional_boolean(row, "is_value_default")
    } else {
        Ok(None)
    }
}

fn ordered(mut values: Vec<SettingRow>) -> Result<Vec<SettingRow>> {
    let mut names = std::collections::BTreeSet::new();
    if values.iter().any(|value| !value.is_valid() || !names.insert(value.name.clone())) {
        return Err(invalid_data());
    }
    // Stable ordering makes replay and comparisons independent of native catalog ordering.
    values.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(values)
}

#[cfg(test)]
mod tests;

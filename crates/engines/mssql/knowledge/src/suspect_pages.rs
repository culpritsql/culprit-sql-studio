//! An editable retained aggregate, independent of both a page event feed and present integrity.

#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    LocalDatabaseAuthority, SqlServerVersion,
    activity::reads::visibility::{is_missing_right, missing_right_errors},
    authority::{invalid, native_datetime, native_id},
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    catalog::database_properties::DatabasePropertyCode,
    dataset::{DatabaseAnalysis, MssqlDataset, PlainSubject, SAMPLES, Unscoped, UnscopedRead},
    declared_read::{DeclaredRead, ReadRoute, ScanPolicy, SelectedRead, own},
    facts::{
        MssqlFact,
        snapshot::{FactIn, OwnRow, OwnSource},
    },
    operations::reads::Kind,
    publication::LocalPointKind,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, ForeignRow, OnStandby, ReadId, ReadRow, Recipe,
        Repeats, Shared, Texts, WithoutRights,
    },
    safety::{Admission, DeclaredSql, Owner},
    sql_time::catalog_clock_is_checkdb_sentinel,
};
use culprit_model::{
    Counter, Coverage, Error, ErrorCode, GenericSection, LocalizedText, MeasurementScope, Result, Source,
    SourceContinuity, SourceState, StateSourceCoverage, UtcInstant,
    coverage::{SourcePart, WhyPartial, source_outcome},
    i18n::MessageValue,
    message,
};
use culprit_mssql_portable::ID;
use culprit_protocol::{
    CapturedRead, CollectionBudget, CollectionDescription, CollectionDescriptionFields, CollectionStop,
    CollectionTarget, DatasetFields, EngineTypes, NativeReadContext, ObservationFrame, RecipePurpose, Sample,
    SourcePartition, StateSnapshotDescription,
    own_rows::{HostRow, RowSource, StoredRow, describe},
    recipes::RecipeSubject,
    saved_report::OwnRead,
    saved_scan::ScanUse,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod section;
pub(crate) use section::explain_scanned;
pub use section::{SECTION, build_section, from_retained, from_scan};

pub const SOURCE: &str = "suspect_pages";
pub const CAPTURE_SOURCE: &str = "suspect-page-history-state";
pub const MSSQL_SUSPECT_PAGES_KIND: crate::own_reports::MssqlReportKind =
    crate::own_reports::MssqlReportKind::SuspectPages;
pub const MAX_ROWS: u32 = 1;
/// How many damaged pages the query names, the ones that were seen last. `TOP` in [`QUERY`] is the same number.
pub const MAX_PAGES: usize = 10;
pub const QUERY: &str = concat!(
    r#"BEGIN TRY EXEC /* culprit */ sys.sp_executesql N'DECLARE /* culprit */ @created datetime,@verify int,@verify_name nvarchar(60);
SELECT /* culprit */ @created=d.create_date,@verify=d.page_verify_option,@verify_name=d.page_verify_option_desc FROM sys.databases d WHERE d.database_id=DB_ID() OPTION(MAXDOP 1);
SELECT /* culprit */ CONVERT(varchar(40),SYSUTCDATETIME(),127)+N''Z'' AS observed_at,DB_ID() AS native_database_id,DB_NAME() AS database_name,CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),N''Updateability'')) AS updateability,0 AS native_error,COUNT_BIG(CASE WHEN event_type IN(1,2,3) THEN 1 END) AS count,COUNT_BIG(*) AS retained_rows,CASE WHEN (SELECT COUNT_BIG(*) FROM msdb.dbo.suspect_pages)>=1000 THEN 1 ELSE 0 END AS table_is_full,@verify AS page_verify_option,@verify_name AS page_verify_option_desc,CONVERT(varchar(23),CONVERT(datetime,DATABASEPROPERTYEX(DB_NAME(),N''LastGoodCheckDbTime'')),126) AS last_good_checkdb_without_offset,CONVERT(varchar(23),@created,126) AS database_created_without_offset,COUNT_BIG(CASE WHEN event_type IN(1,2,3) AND last_update_date<@created THEN 1 END) AS before_database,CONVERT(varchar(30),MAX(CASE WHEN event_type IN(1,2,3) THEN last_update_date END),126) AS last_native_at,(SELECT TOP(10) p.file_id,p.page_id,p.event_type,CONVERT(varchar(30),p.last_update_date,126) AS last_reported,CASE WHEN p.last_update_date<GETDATE() THEN DATEDIFF(minute,p.last_update_date,GETDATE()) ELSE 0 END AS minutes_ago FROM msdb.dbo.suspect_pages p WHERE p.database_id=DB_ID() AND p.event_type IN(1,2,3) ORDER BY p.last_update_date DESC,p.file_id,p.page_id FOR JSON PATH) AS pages FROM msdb.dbo.suspect_pages WHERE database_id=DB_ID() OPTION(MAXDOP 1)'; END TRY BEGIN CATCH IF ERROR_NUMBER() NOT IN(207,208,916,"#,
    missing_right_errors!(),
    r#") THROW; SELECT /* culprit */ CONVERT(varchar(40),SYSUTCDATETIME(),127)+N'Z' AS observed_at,DB_ID() AS native_database_id,DB_NAME() AS database_name,CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),N'Updateability')) AS updateability,ERROR_NUMBER() AS native_error,CAST(NULL AS bigint) AS count,CAST(NULL AS bigint) AS retained_rows,CAST(NULL AS int) AS table_is_full,CAST(NULL AS int) AS page_verify_option,CAST(NULL AS nvarchar(60)) AS page_verify_option_desc,CAST(NULL AS varchar(23)) AS last_good_checkdb_without_offset,CAST(NULL AS varchar(23)) AS database_created_without_offset,CAST(NULL AS bigint) AS before_database,CAST(NULL AS varchar(30)) AS last_native_at,CAST(NULL AS nvarchar(max)) AS pages OPTION(MAXDOP 1); END CATCH;"#
);

pub struct SuspectPages;

impl DeclaredRecipe for SuspectPages {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.suspect-pages"),
        version: 6,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: crate::platform::BOXED_EDITIONS,
        rights: crate::rights::SUSPECT_PAGES,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Inclusive(bounded_budget),
        // The highest number of SQL Server 2017 and 2025, at any size. The pages and the log are those of the first read with
        // empty caches. It reserves no query memory. While nobody had said so, it waited behind others that did, although it
        // could have answered.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(815),
            log_writes: AtMost(2_494),
            memory_grants: AtMost(0),
            at_high_cpu: None,
            at_busy_disk: None,
        }),
        repeats: Repeats::EverySeconds(900),
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: true,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::LocalDatabase]),
            statements: |_, _| Ok(vec![Kind::SuspectPages.sql()]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        use crate::{
            operations::reads::suspect_pages::fixture::row,
            reads::WITHOUT_RIGHT,
            row::{Val, replace},
        };
        let here = |row| vec![replace(&row, &[("database_name", Val::Text("shop".into()))])];
        let refused = replace(&row(0, 0), &[("native_error", Val::Int(229))]);
        vec![vec![
            (&["msdb.dbo.suspect_pages"], here(row(2, 3))),
            (&[WITHOUT_RIGHT, "msdb.dbo.suspect_pages"], here(refused)),
        ]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "active_rows": "2", "retained_rows": "3" })
    }
}

impl crate::reads::OwnRead for SuspectPages {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::SuspectPages));
    const SOURCES: &'static [&'static str] = &[SOURCE];
    const READER: Reader = Reader::LocalPoint;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for SuspectPages {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::Refused),
        answered_by: None,
        read_by: ScanUse::Read(DatabaseAnalysis::DamagedPages),
    };
}

/// What the server keeps about the damaged pages of a database, with the clock and the key of its own read.
impl<Request, Source, Row> From<SuspectPageSample> for MssqlFact<Request, Source, Row> {
    fn from(sample: SuspectPageSample) -> Self {
        Self::SuspectPages(Box::new(sample.into()))
    }
}

impl ReadRow for ForeignRow<SuspectPageSample> {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        Ok(self.0.key.clone())
    }
    fn is_valid(&self) -> bool {
        valid_sample(self)
    }
}

/// What one capture may spend.
pub const BUDGET: CollectionBudget = CollectionBudget {
    page_rows: MAX_ROWS,
    max_snapshot_rows: MAX_ROWS,
    page_bytes: 64 * 1024,
    total_bytes: 64 * 1024,
    max_sql_bytes: CollectionBudget::upper_limits().max_sql_bytes,
    max_plan_bytes: CollectionBudget::upper_limits().max_plan_bytes,
    max_pages: 1,
    max_queries: 12,
    statement_timeout_ms: 1000,
    total_timeout_ms: 5000,
};

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_sql_bytes: requested.max_sql_bytes,
        max_plan_bytes: requested.max_plan_bytes,
        ..requested.intersection(&BUDGET)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = ID)]
pub enum SuspectPagesDataset {
    SuspectPages,
}

impl EngineTypes for SuspectPages {
    type Row = SuspectPageRow;
    type Scope = SuspectPagesScope;
    type Target = ();
    type Dataset = SuspectPagesDataset;
}

pub type SuspectPagesRead = CapturedRead<SuspectPages>;
pub type SuspectPageSample = Sample<SuspectPageRow>;

/// Keep the native acquisition timestamp in the same witness that goes to storage and meaning.
pub fn sample(row: SuspectPageRow, observed_at: UtcInstant) -> Result<SuspectPageSample> {
    let key = sample_key(&row)?;
    Ok(Sample { source: READ.source_id(), key, observed_at, row })
}

/// Each read of the same database has the same key, so an incident finds its row again.
fn sample_key(row: &SuspectPageRow) -> Result<String> {
    if !row.is_valid() {
        return invalid();
    }
    let bytes = serde_json::to_vec(&(&row.database, row.native_database_id.to_string()))
        .map_err(|_| CollectionStop::InvalidPage.error())?;
    Ok(culprit_model::plan::digest(&bytes))
}

pub fn valid_sample(sample: &SuspectPageSample) -> bool {
    sample.source.as_str() == SOURCE && sample_key(&sample.row).is_ok_and(|key| key == sample.key)
}

pub const READ: DeclaredRead<SuspectPages, SuspectPagesSection> = DeclaredRead {
    source: Source {
        name: SOURCE,
        reads: culprit_model::catalog_key!("provider.mssql.source.suspect_pages"),
        delivers: &[],
        needs: SuspectPages::RECIPE.rights.named,
    },
    query: QUERY,
    scan: ScanPolicy::Always,
    available,
    max_rows: MAX_ROWS,
    selected: SelectedRead {
        source: CAPTURE_SOURCE,
        context: selected_context,
        publication: LocalPointKind::SuspectPagesContext,
        section: from_retained,
    },
    admit: |description| description_context(description).map(drop),
    validate: validate_read,
    meaning: explain,
};

fn available(version: SqlServerVersion, route: ReadRoute) -> bool {
    match route {
        ReadRoute::Scan | ReadRoute::OptInScan => version.is_local_instance(),
        ReadRoute::Selected => {
            version.is_local_instance() && SuspectPages::RECIPE.editions.contains(&i64::from(version.edition.get()))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "route", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub enum SuspectPagesScope {
    Scan { database_writable: Option<bool> },
    Selected { native_database: culprit_model::NativeIdentity, database_writable: bool },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct SuspectPageRow {
    pub database: String,
    pub native_database_id: u32,
    pub database_writable: Option<bool>,
    pub active_rows: Counter,
    pub retained_rows: Counter,
    /// All databases of the server share a table with room for 1,000 pages. The server records no more until somebody
    /// deletes old ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub table_is_full: bool,
    /// How SQL Server notices a damaged page of this database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub page_verify: Option<DatabasePropertyCode>,
    /// The last `DBCC CHECKDB` without an error that the server has on record, by its own clock. 1900 stands for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last_good_checkdb_without_offset: Option<String>,
    /// Set if some of the damaged pages were last met before the database was created or renamed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub before_database: Option<PagesBeforeDatabase>,
    pub last_reported_time_without_offset: Option<String>,
    /// The pages that are still marked as damaged, the one that was seen last first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<SuspectPage>>", optional)]
    pub pages: Vec<SuspectPage>,
}

/// The server deletes the rows of a database that somebody drops, and a restore marks them as restored. A rename moves the
/// date of the database, and its damaged pages stay damaged. So these rows count like all others. Only after a database was
/// detached can another one get its number, and with it these rows.
/// https://learn.microsoft.com/sql/relational-databases/backup-restore/manage-the-suspect-pages-table-sql-server
/// https://learn.microsoft.com/sql/relational-databases/system-catalog-views/sys-databases-transact-sql
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct PagesBeforeDatabase {
    pub pages: Counter,
    pub database_since_without_offset: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct SuspectPage {
    pub file_id: u32,
    pub page_id: u32,
    pub damage: PageDamage,
    pub last_reported_time_without_offset: String,
    /// How long before the read that was, by the clock of the server. So nobody has to know its time zone, and at most the
    /// hour of summer time is wrong.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub minutes_ago: Option<u32>,
}

impl SuspectPage {
    /// Where it is in the database, as `DBCC` counts files and pages.
    pub fn place(&self) -> (u32, u32) {
        (self.file_id, self.page_id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = ID)]
pub enum PageDamage {
    ReadFailed,
    BadChecksum,
    TornPage,
}

impl PageDamage {
    /// `None` for a page that was restored, repaired or deallocated since.
    pub fn of_event(event_type: u32) -> Option<Self> {
        match event_type {
            1 => Some(Self::ReadFailed),
            2 => Some(Self::BadChecksum),
            3 => Some(Self::TornPage),
            _ => None,
        }
    }
}

impl SuspectPageRow {
    pub fn is_valid(&self) -> bool {
        !self.database.trim().is_empty()
            && self.database.len() <= 2048
            && native_id(self.native_database_id)
            && self.active_rows <= self.retained_rows
            && self.retained_rows.get() <= i64::MAX as u64
            // last_update_date is datetime; the acquisition clock comes from datetime2.
            && self.last_reported_time_without_offset.as_deref().is_none_or(native_time)
            && self.page_verify.as_ref().is_none_or(DatabasePropertyCode::is_valid)
            && self
                .last_good_checkdb_without_offset
                .as_deref()
                .is_none_or(|at| catalog_clock_is_checkdb_sentinel(at).is_some())
            && self.before_database.as_ref().is_none_or(|before| {
                (1..=self.active_rows.get()).contains(&before.pages.get())
                    && native_time(&before.database_since_without_offset)
            })
            && self.pages.len() <= MAX_PAGES
            && self.pages.iter().all(|page| native_time(&page.last_reported_time_without_offset))
            && (self.active_rows.get() != 0 || self.last_reported_time_without_offset.is_none())
    }

    /// What the answer lacks although nothing failed.
    pub fn part(&self) -> Option<SourcePart> {
        self.table_is_full.then_some(SourcePart::Because(WhyPartial::NotRecording))
    }

    /// The host checks the singleton row limit and translates native columns to this value.
    pub fn from_batch(native_error: i64, point: Option<Self>) -> Result<Self> {
        match native_error {
            0 => point.filter(Self::is_valid).ok_or_else(|| CollectionStop::InvalidPage.error()),
            207 | 208 => Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("view.suspect_pages.unavailable"))),
            error if error == 916 || is_missing_right(error) => {
                Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("view.suspect_pages.unavailable")))
            }
            _ => invalid(),
        }
    }
}

fn native_time(value: &str) -> bool {
    native_datetime(value, "1753", 3)
}

/// A host's row with the page history of a database.
pub trait PageHistorySample {
    fn page_history(&self) -> Option<&SuspectPageSample>;
}

impl<Row: OwnRow> PageHistorySample for Row {
    fn page_history(&self) -> Option<&SuspectPageSample> {
        let fact: &FactIn<Row> = self.lend()?;
        let MssqlFact::SuspectPages(sample) = fact else { return None };
        (StoredRow::is_valid(self) && self.sample().is_plain()).then_some(sample)
    }
}

/// What a scan knows about this read, live or from a saved capture.
pub(crate) fn scan_description(
    target: CollectionTarget,
    database_writable: Option<bool>,
    (observed_from, observed_until): (UtcInstant, UtcInstant),
    source: StateSourceCoverage,
) -> CollectionDescription<SuspectPages> {
    CollectionDescriptionFields {
        target,
        partition: SourcePartition::Target,
        source: READ.source_id(),
        continuity: SourceContinuity::Unverified,
        observation: ObservationFrame::Snapshot {
            observed_from,
            observed_until,
            records: source.records,
            sources: vec![source],
        },
        scope: SuspectPagesScope::Scan { database_writable },
    }
}

/// The same read for a scan that has only the saved capture.
pub(crate) fn of_saved(
    context: NativeReadContext,
    source: &StateSourceCoverage,
    samples: &[&SuspectPageSample],
    read_complete: bool,
) -> Result<SuspectPagesRead> {
    let times = context.read_times()?;
    let description = scan_description(context.target, context.database_writable, times, source.clone());
    READ.retain(description, samples.iter().map(|sample| Ok(*sample)), read_complete)
}

pub fn valid_coverage(records: u32, sources: &[culprit_model::StateSourceCoverage]) -> bool {
    records <= MAX_ROWS
        && matches!(sources, [source] if source.source == SOURCE && source.records == records && source.state != SourceState::Empty)
}

/// The read as its capture describes it. The selected native ID and process are acquisition provenance, not the
/// history row's incarnation. The capture has a name of its own, so the read's key is given back here.
pub fn selected_description<D: From<crate::dataset::MssqlDataset> + PartialEq, Row>(
    source: &impl RowSource<Row>,
    snapshot: &StateSnapshotDescription<DatasetFields<D>>,
    native_database: &culprit_model::NativeIdentity,
    database_writable: bool,
) -> Result<CollectionDescription<SuspectPages>> {
    let dataset = DatasetFields::Native(D::from(crate::dataset::MssqlDataset::SuspectPages));
    if source.source_name() != READ.selected.source || snapshot.dataset != dataset {
        return invalid();
    }
    let scope = SuspectPagesScope::Selected { native_database: native_database.clone(), database_writable };
    let mut read = describe(source, |_, _| Ok(scope))?;
    read.source = READ.source_id();
    Ok(read)
}

/// Whether a capture with this scope holds the row: the database, its ID and its role are the ones that were read.
pub(crate) fn scope_holds<Dataset: From<crate::dataset::MssqlDataset> + PartialEq, Row: PageHistorySample>(
    source: &impl RowSource<Row, NativeDataset = Dataset>,
    native_database: &culprit_model::NativeIdentity,
    database_writable: bool,
    row: &Row,
) -> Result<bool> {
    let (Some(snapshot), Some(sample)) = (source.operational_header(), row.page_history()) else { return Ok(false) };
    let description = selected_description(source, snapshot, native_database, database_writable)?;
    READ.retain(description, [Ok(sample)].into_iter(), true).map(|_| true)
}

fn selected_context(description: &CollectionDescription<SuspectPages>) -> Result<NativeReadContext> {
    description_context(description)?.ok_or_else(|| CollectionStop::InvalidPage.error())
}

fn description_context(description: &CollectionDescription<SuspectPages>) -> Result<Option<NativeReadContext>> {
    own(description)?;
    let Some(database) = description.target.database() else { return invalid() };
    let ObservationFrame::Snapshot { observed_from, observed_until, records, sources } = &description.observation
    else {
        return invalid();
    };
    if description.source.as_str() != SOURCE || !valid_coverage(*records, sources) || database.engine != ID {
        return invalid();
    }
    match &description.scope {
        SuspectPagesScope::Scan { .. } if description.partition == SourcePartition::Target => Ok(None),
        SuspectPagesScope::Selected { native_database, database_writable } => {
            let context = NativeReadContext {
                target: description.target.clone(),
                partition: description.partition.clone(),
                observed_from: observed_from.to_string(),
                observed_until: observed_until.to_string(),
                database_writable: Some(*database_writable),
            };
            let encoded = serde_json::to_vec(native_database).map_err(|_| crate::row::invalid_data())?;
            let authority = LocalDatabaseAuthority {
                identity: native_database.clone(),
                recovery_epoch: culprit_model::Digest::parse(&culprit_model::plan::digest(&encoded))?,
            };
            if authority.matches(&context) { Ok(Some(context)) } else { invalid() }
        }
        _ => invalid(),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct SuspectPagesSection {
    pub title: LocalizedText,
    pub summary: LocalizedText,
    pub source_state: SourceState,
    pub unavailable_reason: Option<LocalizedText>,
    pub read_complete: Option<bool>,
    pub active_rows: Option<Counter>,
    pub retained_rows: Option<Counter>,
    pub observed_at: Option<UtcInstant>,
    pub last_reported_time_without_offset: Option<String>,
    pub limitations: Vec<LocalizedText>,
}

fn read_reason(source: &StateSourceCoverage) -> Option<LocalizedText> {
    match source.error_code {
        Some(ErrorCode::PermissionDenied) => Some(message!("view.suspect_pages.permission").into()),
        Some(ErrorCode::Unsupported) => Some(message!("view.suspect_pages.unsupported").into()),
        code => source
            .stopped
            .map(|stop| stop.error().message_source().into())
            .or_else(|| code.map(|_| message!("view.suspect_pages.read_failed").into())),
    }
}

fn limitations() -> Vec<LocalizedText> {
    [
        message!("view.suspect_pages.limit.scope"),
        message!("view.suspect_pages.limit.incarnation"),
        message!("view.suspect_pages.limit.editable"),
        message!("view.suspect_pages.limit.capacity"),
        message!("view.suspect_pages.limit.zero"),
        message!("view.suspect_pages.limit.time"),
    ]
    .into_iter()
    .map(Into::into)
    .collect()
}

fn unavailable_section(reason: Option<LocalizedText>) -> SuspectPagesSection {
    SuspectPagesSection {
        title: message!("view.suspect_pages.title").into(),
        summary: message!("view.suspect_pages.unavailable").into(),
        source_state: SourceState::Unavailable,
        unavailable_reason: reason,
        read_complete: None,
        active_rows: None,
        retained_rows: None,
        observed_at: None,
        last_reported_time_without_offset: None,
        limitations: limitations(),
    }
}

/// Qualify the declared witness independently of report wording.
pub fn validate_scan_read(
    server: &culprit_model::ServerInfo,
    identity: Option<&culprit_model::DatabaseIdentity>,
    read: &SuspectPagesRead,
) -> Result<()> {
    if server.engine != crate::ID
        || !matches!(read.description.scope, SuspectPagesScope::Scan { .. })
        || read.description.target.database().is_none_or(|database| {
            database.database != server.database || identity.is_some_and(|identity| database != identity)
        })
    {
        return Err(CollectionStop::InvalidPage.error());
    }
    validate_read(read)
}

pub fn validate_read(read: &SuspectPagesRead) -> Result<()> {
    (READ.admit)(&read.description)?;
    own(read)?;
    let Some(sample) = read.rows.first() else { return Ok(()) };
    let row = &sample.row;
    let matches_scope = match &read.description.scope {
        SuspectPagesScope::Scan { database_writable } => {
            database_writable.zip(row.database_writable).is_none_or(|(scope, observed)| scope == observed)
        }
        SuspectPagesScope::Selected { native_database, database_writable } => {
            native_database.id == row.native_database_id.to_string()
                && row.database_writable == Some(*database_writable)
        }
    };
    if !valid_sample(sample)
        || !matches_scope
        || read.description.target.database().is_none_or(|database| database.database != row.database)
    {
        return invalid();
    }
    Ok(())
}

fn explain(read: Option<&CapturedRead<SuspectPages>>, coverage: &Coverage) -> Result<Option<SuspectPagesSection>> {
    let outcomes = coverage.outcomes();
    let outcome = source_outcome(&outcomes, SOURCE);
    let mut section = unavailable_section(outcome.and_then(|outcome| outcome.reason.clone()));
    let Some(read) = read else {
        let Some(outcome) = outcome else { return Ok(None) };
        section.source_state = match outcome.state {
            SourceState::Collected | SourceState::Empty | SourceState::Partial => SourceState::Partial,
            state => state,
        };
        return Ok(Some(section));
    };
    validate_read(read)?;
    let ObservationFrame::Snapshot { sources, .. } = &read.description.observation else { return invalid() };
    let [source] = sources.as_slice() else { return invalid() };
    let missing_rows = !read.read_complete && matches!(source.state, SourceState::Collected | SourceState::Partial);
    let partial = missing_rows || source.state == SourceState::Partial;
    section.read_complete = Some(read.read_complete);
    section.source_state = if partial { SourceState::Partial } else { source.state };
    section.unavailable_reason = read_reason(source).or(section.unavailable_reason);
    if !read.read_complete || partial {
        let known = source.missing_rows_message().filter(|_| !missing_rows);
        section.limitations.push(known.unwrap_or_else(|| message!("view.suspect_pages.limit.read")).into());
    }
    if let Some(sample) = read.rows.first() {
        let row = &sample.row;
        if outcome.is_some_and(|outcome| matches!(outcome.state, SourceState::Unavailable | SourceState::NotApplicable))
        {
            return invalid();
        }
        section.active_rows = Some(row.active_rows);
        section.retained_rows = Some(row.retained_rows);
        section.observed_at = Some(sample.observed_at.clone());
        section.last_reported_time_without_offset = row.last_reported_time_without_offset.clone();
        section.summary = message!(
            "view.suspect_pages.recorded",
            retained = MessageValue::Digits(row.retained_rows.get().to_string()),
            active = MessageValue::Digits(row.active_rows.get().to_string())
        )
        .into();
    }
    Ok(Some(section))
}

/// The description of a capture that asked about one database.
pub fn recorded_description<Source: OwnSource>(
    source: &Source,
) -> Result<CollectionDescriptionFields<SuspectPagesScope>> {
    let scope: Option<&FactIn<Source::Row>> = source.lend();
    let (Some(MssqlFact::SuspectPagesScope { native_database, database_writable }), Some(snapshot)) =
        (scope, source.operational_header())
    else {
        return invalid();
    };
    selected_description(source, snapshot, native_database, *database_writable)
}

/// Where and when a capture read the pages.
pub fn recorded_context(source: &impl OwnSource) -> Result<NativeReadContext> {
    (READ.selected.context)(&recorded_description(source)?)
}

pub fn recorded_sample(row: &impl PageHistorySample) -> Result<&SuspectPageSample> {
    row.page_history().map_or_else(invalid, Ok)
}

pub fn read_rows<Source: OwnSource>(
    source: &Source,
    rows: &[&Source::Row],
    read_complete: bool,
) -> Result<SuspectPagesRead> {
    READ.retain(recorded_description(source)?, rows.iter().map(|row| recorded_sample(*row)), read_complete)
}

/// The section of a capture that the host lends.
pub(crate) fn explain_saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<GenericSection> {
    let Some(MssqlFact::SuspectPagesScope { native_database, database_writable }) = read.scope else {
        return invalid();
    };
    if read.source != READ.selected.source {
        return invalid();
    }
    let (observed_from, observed_until) = read.context.read_times()?;
    let description = CollectionDescriptionFields {
        target: read.context.target.clone(),
        partition: read.context.partition.clone(),
        source: READ.source_id(),
        continuity: read.continuity.clone(),
        observation: ObservationFrame::Snapshot {
            observed_from,
            observed_until,
            records: read.records,
            sources: read.declared.to_vec(),
        },
        scope: SuspectPagesScope::Selected {
            native_database: (**native_database).clone(),
            database_writable: *database_writable,
        },
    };
    let rows = read.rows.iter().map(|row| match row.own()? {
        MssqlFact::SuspectPages(sample) if row.sample.is_plain() => Ok(&sample.0),
        _ => invalid(),
    });
    (READ.selected.section)(&READ.retain(description, rows, read.is_complete())?)
}

#[cfg(test)]
mod tests;

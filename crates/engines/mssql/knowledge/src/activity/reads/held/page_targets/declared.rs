//! What the reads of the pages that requests wait for declare. The tasks that hold a page and the statements that write to
//! it have files of their own.
#[cfg(any(test, feature = "native-test-support"))]
use super::{fixture, shared_tempdb};
use super::{
    participants::checks_with_tasks,
    shared_tempdb::{metadata_sql, proof_sql},
    sql::{self, PagesOf, TaskRows},
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::held::participants::listed_checks_sql,
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    catalog::reads::index_operations,
    dataset::{DatabaseAnalysis, MssqlDataset, PlainSubject, SAMPLES, Unscoped},
    focused_recipe::MssqlFocusedRecipeKind,
    local_source::{Detail, instance_batch},
    read_sources::activity::PAGE_WAIT_TARGETS,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, Hidden, Lacking, NestedTexts, OnStandby, OwnRead,
        PartWithRights, ReadId, ReadRow, Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    request_work::{
        page_waits::{
            PageWaitObservation,
            budget::{bounded_budget, focused_budget},
        },
        participant::measured_in,
    },
    rights,
    row::Val,
    safety::{Admission, DeclaredSql, activity::page_requests},
    statement_texts::{self, MODULE_NAMES},
};
use culprit_model::{MeasurementScope, Result, SharedResourceKind, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    DatasetFields, RecipePurpose,
    activity::{ActivityLock, NativeSessionDetails, RequestPoint},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

/// What pages belong to. A page without its object names the right, and the statement that shows the object to a login that
/// has it. Nobody can say either whether a page is a leaf of an index, and what else waited for that index.
pub(super) const OBJECTS: PartWithRights = PartWithRights {
    rights: rights::DEFINITION,
    hides: &[
        Hidden::Column("catalog_object_id"),
        Hidden::Column("schema_name"),
        Hidden::Column("object_name"),
        Hidden::Column("object_created_without_offset"),
        Hidden::Column("object_modified_without_offset"),
        Hidden::Column("catalog_index_id"),
        Hidden::Column("index_name"),
        Hidden::Column("index_type"),
        Hidden::Column("catalog_partition_id"),
        Hidden::Column("catalog_partition_number"),
        Hidden::Column("catalog_hobt_id"),
    ],
    lacks: &[
        Lacking::Field("object"),
        Lacking::Field("object_lookup"),
        Lacking::Field("kind"),
        Lacking::Field("index_operations"),
    ],
};

/// The same in tempdb, where nobody reads the counters of an index.
const OBJECTS_OF_TEMPDB: PartWithRights = PartWithRights {
    lacks: &[Lacking::Field("object"), Lacking::Field("object_lookup"), Lacking::Field("kind")],
    ..OBJECTS
};

/// The parallel tasks of the requests. The statement asks whether the login has the right, and goes without them if it hasn't.
const TASKS: PartWithRights = PartWithRights {
    rights: rights::TASKS,
    hides: &[Hidden::Rows(|row| row.get("task_address").is_some_and(|address| *address != Val::Null))],
    lacks: &[Lacking::RowsOf(PAGE_WAIT_TARGETS.id)],
};

/// The pages that the requests and the tasks of one database wait for.
pub struct PageWaitTargets;

impl DeclaredRecipe for PageWaitTargets {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.page-wait-targets"),
        version: 8,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES, OBJECTS, TASKS],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::PageLookup),
            statements: |admission, _| Ok(waiting_pages(admission)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([
            { "original_activity": null, "database_writable": true },
            { "request": { "key": { "session": { "id": "43" } } }, "task_wait": { "session_id": 43 } },
        ])
    }
}

/// The pages that the tasks of known requests wait for.
pub struct PageWaitTasks;

impl DeclaredRecipe for PageWaitTasks {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.page-wait-tasks"),
        version: 11,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        rights: rights::SERVER_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES, OBJECTS],
        limit: CaptureLimit::Source(bounded_budget),
        // The highest number of the measured releases, on a small server.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(15),
            log_writes: AtMost(0),
            memory_grants: AtMost(0),
            at_busy_disk: Some("it says which pages the requests wait for"),
            ..Uses::UNMEASURED
        }),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::PageLookup),
            statements: |admission, _| Ok(waiting_tasks(admission)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        fixture::recordings_of_tasks()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([
            { "source": "page wait targets", "stopped": "source-unavailable" },
            { "observed_address": { "database_id": 7, "page_id": 4144 } },
        ])
    }
}

/// The pages of tempdb that anybody on the instance waits for.
pub struct SharedTempdbPageWaitTargets;

impl DeclaredRecipe for SharedTempdbPageWaitTargets {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.shared-tempdb-page-wait-targets"),
        version: 9,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        rights: rights::INSTANCE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES, OBJECTS_OF_TEMPDB],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::Endpoint(Detail::PageLookup),
            statements: |admission, _| Ok(waiting_tempdb_pages(admission)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        shared_tempdb::fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([
            { "original_activity": null, "database_writable": null },
            { "observed_address": { "database_id": 2, "page_id": 4144 }, "task_wait": { "session_id": 42 } },
        ])
    }
}

/// The page that one request waited for.
pub struct FocusedPageWait;

impl DeclaredRecipe for FocusedPageWait {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.focused-page-wait"),
        version: 7,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::ONE_RUN,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES, OBJECTS],
        limit: CaptureLimit::Source(focused_budget),
        cost: Cost::ApprovedUnmeasured("on an overloaded server with 2025 one of its statements took 739 ms"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::PageLookup),
            statements: |admission, _| Ok(page_of_one_request(admission)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        fixture::recordings_of_one_request()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([
            { "kind": "focused-page-wait-scope" },
            { "source": "page wait targets", "target": { "scope": "database" } },
            { "observed_address": { "database_id": 7, "page_id": 4144 } },
        ])
    }
}

/// The page of tempdb that one request waited for, and any page if a poll of the whole server saw the wait.
pub struct FocusedSharedTempdbPageWait;

impl DeclaredRecipe for FocusedSharedTempdbPageWait {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.focused-shared-tempdb-page-wait"),
        version: 10,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        rights: rights::INSTANCE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES, OBJECTS_OF_TEMPDB],
        limit: CaptureLimit::Source(focused_budget),
        cost: Cost::ApprovedUnmeasured("on an overloaded server with 2025 one of its statements took 939 ms"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::Endpoint(Detail::PageLookup),
            statements: |admission, _| Ok(focused_tempdb_page(admission)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        shared_tempdb::fixture::recordings_of_one_request()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!([
            { "kind": "focused-page-wait-scope" },
            { "source": "page wait targets", "target": { "scope": "shared" } },
            { "observed_address": { "database_id": 2, "page_id": 4144 } },
        ])
    }
}

fn waiting_pages(admission: Admission) -> Vec<String> {
    let mut statements = every_wait(admission, TaskRows::Documented);
    statements.extend(found_waits());
    statements.extend(mapped_pages(admission, super::MAX_PAGES));
    statements
}

fn every_wait(admission: Admission, wanted: TaskRows) -> Vec<String> {
    page_requests(admission, |identity, reads| sql::observation(identity, reads, wanted))
}

/// The tasks of known requests. If SQL Server refuses them, the requests are asked for alone.
fn waiting_tasks(admission: Admission) -> Vec<String> {
    let mut statements = found_waits();
    for wanted in [TaskRows::Asked, TaskRows::Refused] {
        statements.extend(every_wait(admission, wanted));
    }
    statements.extend(mapped_pages(admission, super::MAX_PAGES));
    statements.extend(tempdb_pages());
    statements.extend(pages_elsewhere());
    statements
}

/// Each wait for a page with a name is checked again, with its task when the server shows tasks.
fn found_waits() -> Vec<String> {
    vec![listed_checks_sql(), checks_with_tasks()]
}

/// The pages of the waits it found, looked at twice around their statements and index counters.
pub(super) fn mapped_pages(admission: Admission, pages: usize) -> Vec<String> {
    let mut statements = vec![
        index_operations::Layout::inventory_sql(),
        instance_batch::proof(Detail::PageLookup),
        sql::headers(PagesOf::RequestDatabase),
        statement_texts::query_by_handle(),
    ];
    let [current, _] = index_operations::Layout::declared_layouts();
    statements.extend((1..=pages).map(|count| index_operations::targeted::query(&current, count)));
    if matches!(admission, Admission::EndpointOrAzure(_)) {
        statements.push(crate::resources::reads::sql::DATABASE.latest());
    }
    statements
}

fn one_request(admission: Admission) -> Vec<String> {
    let mut statements = page_requests(admission, sql::focused_observation);
    statements.push(listed_checks_sql());
    statements
}

pub(super) fn focused_page(admission: Admission) -> Vec<String> {
    let mut statements = one_request(admission);
    statements.extend(mapped_pages(admission, 1));
    statements
}

/// Everybody shares tempdb, so a page there is looked at alone.
fn page_of_one_request(admission: Admission) -> Vec<String> {
    let mut statements = focused_page(admission);
    statements.push(sql::headers(PagesOf::SharedTempdb));
    statements
}

fn waiting_tempdb_pages(admission: Admission) -> Vec<String> {
    let mut statements = every_wait(admission, TaskRows::Documented);
    statements.extend(found_waits());
    statements.extend(tempdb_pages());
    statements
}

fn focused_tempdb_page(admission: Admission) -> Vec<String> {
    let mut statements = one_request(admission);
    statements.extend(tempdb_pages());
    statements.extend(pages_elsewhere());
    statements
}

/// The requests of a whole server can wait for pages of any database. Only the connected one has a catalog at hand.
pub(super) fn pages_elsewhere() -> Vec<String> {
    vec![sql::headers(PagesOf::RequestDatabase), sql::headers(PagesOf::AnyDatabase), sql::names_elsewhere()]
}

pub(super) fn tempdb_pages() -> Vec<String> {
    vec![
        metadata_sql("@P1"),
        proof_sql(),
        sql::headers(PagesOf::SharedTempdb),
        statement_texts::query_by_handle(),
        instance_batch::proof(Detail::PageLookup),
    ]
}

impl OwnRead for PageWaitTargets {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::PageWaitTargets));
    const SOURCES: &'static [&'static str] = &[PAGE_WAIT_TARGETS.id];
    const READER: Reader = Reader::PagePopulation;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl OwnRead for PageWaitTasks {
    const SELECTS: Selects = Selects::Focused(MssqlFocusedRecipeKind::PageWaitTasks);
    const SOURCES: &'static [&'static str] = &[PAGE_WAIT_TARGETS.id];
    const READER: Reader = Reader::PagePopulation;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl OwnRead for SharedTempdbPageWaitTargets {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::PageWaitTargets));
    const SOURCES: &'static [&'static str] = &[PAGE_WAIT_TARGETS.id];
    const READER: Reader = Reader::PagePopulation;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl OwnRead for FocusedPageWait {
    const SELECTS: Selects = Selects::Focused(MssqlFocusedRecipeKind::PageWait);
    const SOURCES: &'static [&'static str] = &[PAGE_WAIT_TARGETS.id];
    const READER: Reader = Reader::PagePopulation;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl OwnRead for FocusedSharedTempdbPageWait {
    const SELECTS: Selects = Selects::Focused(MssqlFocusedRecipeKind::PageWait);
    const SOURCES: &'static [&'static str] = &[PAGE_WAIT_TARGETS.id];
    const READER: Reader = Reader::PagePopulation;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for PageWaitTargets {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Any,
        complete_without_scope: false,
        unscoped: Unscoped::NeedsInput,
        answered_by: None,
        read_by: ScanUse::<DatabaseAnalysis>::EvidenceOnly(EvidenceUse::Incidents),
    };
}

impl<Session: NativeSessionDetails, Lock: ActivityLock> ReadRow for PageWaitObservation<RequestPoint<Session, Lock>> {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["request/**"],
        asked: &[],
        record: |page, fields| fields.add_request("request", &page.request),
        mask: |page, grammar| page.redact_for_grammar(grammar),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |row| measured_in(row.request.scope);
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.source == PAGE_WAIT_TARGETS.id && self.is_valid()
    }
}

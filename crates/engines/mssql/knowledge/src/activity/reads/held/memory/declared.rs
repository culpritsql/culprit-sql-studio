//! What the reads of the memory that queries reserve declare: one for a whole database, and one about a single request.
use super::{fields, sql, workload_group};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::{IdentityDetail, page_server_reads::Availability},
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    dataset::{DatabaseAnalysis, MssqlDataset, PlainSubject, SAMPLES, Unscoped, UnscopedRead},
    focused_recipe::MssqlFocusedRecipeKind,
    local_source::Detail,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, Hidden, Lacking, NestedTexts, OnStandby, OwnRead,
        PartWithRights, ReadId, ReadRow, Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    request_work::memory::ExecutionGrantObservation,
    rights,
    safety::{Admission, DeclaredSql, activity::projections},
    scan::areas::request_memory::bounded_budget,
    sources,
    statement_texts::{self, MODULE_NAMES},
};
use culprit_model::{MeasurementScope, Result, SharedResourceKind, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    DatasetFields, RecipePurpose,
    activity::{ActivityLock, RequestPoint, RequestSession},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

/// How much tempdb a workload group may use. The answer names the right beside what the group has used.
const LIMITS_OF_GROUPS: PartWithRights = PartWithRights {
    rights: rights::WORKLOAD_GROUP_LIMITS,
    hides: &[Hidden::Rows(|column| column.str("name").is_some_and(|name| workload_group::is_limit(&name)))],
    lacks: &[Lacking::Field("stored_limits"), Lacking::Field("limits_need"), Lacking::Field("available_columns")],
};

/// Who has or awaits memory for a query in one database.
pub struct CurrentRequestMemory;

impl DeclaredRecipe for CurrentRequestMemory {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.current-request-memory"),
        version: 10,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES, LIMITS_OF_GROUPS],
        limit: CaptureLimit::Source(bounded_budget),
        // The highest number of the measured releases, on a small server.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(112),
            log_writes: AtMost(1_130),
            memory_grants: AtMost(0),
            ..Uses::UNMEASURED
        }),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Activity),
            statements: |_, _| Ok(statements(statement_texts::query_by_handle())),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "granted_kibibytes": "65536",
            "maximum_used_kibibytes": "8192",
            "native_properties": { "query_cost": "1.25" },
        })
    }
}

/// The same about one request that a poll saw, and about everybody who waits for the same memory.
pub struct FocusedRequestMemory;

impl DeclaredRecipe for FocusedRequestMemory {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.focused-request-memory"),
        version: 11,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        rights: rights::ONE_RUN,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES, LIMITS_OF_GROUPS],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(112),
            log_writes: AtMost(2_446),
            memory_grants: AtMost(0),
            at_high_cpu: None,
            at_busy_disk: None,
        }),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Activity),
            statements: |_, _| Ok(statements(statement_texts::query())),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::recordings_of_one_request()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "granted_kibibytes": "65536",
            "maximum_used_kibibytes": "8192",
            "native_properties": { "query_cost": "2.5" },
        })
    }
}

/// `texts` asks for the statements of the requests.
fn statements(texts: String) -> Vec<String> {
    let [database, instances @ ..] = fields::Layout::declared_layouts();
    let mut statements = Vec::new();
    for described in [sql::Described::Everybody, sql::Described::Chosen] {
        let of = |layout, identity, fields| sql::observation(layout, identity, fields, described);
        statements.extend(projections(|identity, fields| of(&database, identity, fields)));
        let instances = instances.iter();
        statements.extend(instances.map(|layout| of(layout, IdentityDetail::Endpoint, Availability::NotApplicable)));
    }
    statements.extend([
        sql::reservations(),
        fields::inventory_sql(false, false),
        fields::inventory_sql(true, false),
        fields::inventory_sql(true, true),
    ]);
    statements.push(texts);
    statements
}

impl OwnRead for CurrentRequestMemory {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::CurrentRequestMemory));
    const SOURCES: &'static [&'static str] = &[sources::CURRENT_REQUEST_MEMORY.name];
    const READER: Reader = Reader::RequestMemory;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl OwnRead for FocusedRequestMemory {
    const SELECTS: Selects = Selects::Focused(MssqlFocusedRecipeKind::RequestMemory);
    const SOURCES: &'static [&'static str] = CurrentRequestMemory::SOURCES;
    const READER: Reader = CurrentRequestMemory::READER;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for CurrentRequestMemory {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::RequestMeasurement),
        answered_by: None,
        read_by: ScanUse::<DatabaseAnalysis>::EvidenceOnly(EvidenceUse::Incidents),
    };
}

impl<Session: RequestSession, Lock: ActivityLock> ReadRow for ExecutionGrantObservation<RequestPoint<Session, Lock>> {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["request/**"],
        asked: &[],
        // The request can end before the server reads it, and its reservation is still there.
        record: |grant, fields| {
            if let Some(request) = &grant.request {
                fields.add_request("request", request);
            }
        },
        mask: |grant, grammar| grant.redact_for_grammar(grammar),
    });
    const SHARED: Shared = Shared::Never;
    // The request of a reservation can be unknown.
    const SCOPE: fn(&Self) -> MeasurementScope = |row| row.scope.unwrap_or(MeasurementScope::Database);
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.source == sources::CURRENT_REQUEST_MEMORY.name && self.is_valid()
    }
}

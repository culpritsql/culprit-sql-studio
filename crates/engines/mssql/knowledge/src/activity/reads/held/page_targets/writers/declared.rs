//! What the read of the statements that write to a page's object declares.
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::{
        held::page_targets::{
            declared::{OBJECTS, focused_page},
            writers::sql,
        },
        page_server_reads::Availability,
    },
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    dataset::{DatabaseAnalysis, PlainSubject, SAMPLES, Unscoped},
    focused_recipe::MssqlFocusedRecipeKind,
    local_source::Detail,
    read_sources::activity::PAGE_WAIT_TARGETS,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, Lacking, NestedTexts, OnStandby, OwnRead,
        PartWithRights, ReadId, ReadRow, Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    request_work::page_waits::{budget::writer_budget, writers::PageWaitWriterObservation},
    rights,
    safety::{Admission, DeclaredSql, activity::page_requests},
    statement_texts::MODULE_NAMES,
};
use culprit_model::{MeasurementScope, Result, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    DefinitionContentKind, RecipePurpose,
    activity::{ActivityLock, RequestPoint, RequestSession},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

/// The page still belongs to the object with the same number, and which statements write is known all the same. Whether they
/// write to this object needs its name. If the question has none either, their relation is
/// [`PageWriterRelation::UnnamedTarget`](culprit_mssql_portable::reports::page_writers::PageWriterRelation::UnnamedTarget).
const PAGE: PartWithRights = PartWithRights {
    lacks: &[
        Lacking::Field("object"),
        Lacking::Field("object_lookup"),
        Lacking::Field("kind"),
        Lacking::Field("index_operations"),
    ],
    ..OBJECTS
};

/// Which of the running statements write to the object of a page.
pub struct PageWaitWriters;

impl DeclaredRecipe for PageWaitWriters {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.focused-page-wait-writers"),
        version: 8,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::ONE_RUN,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES, PAGE],
        limit: CaptureLimit::Source(writer_budget),
        // The highest number of the measured releases, on a small server. Nobody asks this after the poll of a whole server.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(38),
            log_writes: AtMost(0),
            memory_grants: AtMost(0),
            at_busy_disk: Some("it says who writes to the table whose page the others wait for"),
            ..Uses::UNMEASURED
        }),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::PageLookup),
            statements: |admission, _| Ok(statements(admission)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "request": { "key": { "session": { "id": "42" } } },
            "binding": { "accesses": [{ "operation": "insert" }] },
        })
    }
}

fn statements(admission: Admission) -> Vec<String> {
    let mut statements = focused_page(admission);
    statements.extend(page_requests(admission, |_, availability| sql::requests(true, availability)));
    statements.extend([sql::requests(false, Availability::NotApplicable), sql::payloads()]);
    statements
}

impl OwnRead for PageWaitWriters {
    const SELECTS: Selects = Selects::Focused(MssqlFocusedRecipeKind::PageWaitWriters);
    const SOURCES: &'static [&'static str] = &[PAGE_WAIT_TARGETS.id];
    const READER: Reader = Reader::PageWriters;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for PageWaitWriters {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Nobody,
        complete_without_scope: false,
        unscoped: Unscoped::NeedsInput,
        answered_by: None,
        read_by: ScanUse::<DatabaseAnalysis>::EvidenceOnly(EvidenceUse::Incidents),
    };
}

impl<Session: RequestSession, Lock: ActivityLock> ReadRow for PageWaitWriterObservation<RequestPoint<Session, Lock>> {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["page/request/**", "candidates/*/plan", "candidates/*/request/**"],
        asked: &[],
        record: |writers, fields| {
            if let Some(page) = &writers.page {
                fields.add_request("page/request", &page.request);
            }
            for (index, candidate) in writers.candidates.iter().enumerate() {
                fields.add(DefinitionContentKind::Plan, format_args!("candidates/{index}/plan"), &candidate.plan);
                if let Some(request) = &candidate.request {
                    fields.add_request(format_args!("candidates/{index}/request"), request);
                }
            }
        },
        mask: |writers, _| writers.redact(),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.page.as_ref().is_none_or(|page| page.source == PAGE_WAIT_TARGETS.id) && self.is_valid()
    }
}

//! What the read of the task that holds a page declares.
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::held::page_targets::{
        declared::{OBJECTS, mapped_pages, pages_elsewhere, tempdb_pages},
        holders::{bounded_budget, sql},
        participants,
    },
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    dataset::{DatabaseAnalysis, PlainSubject, SAMPLES, Unscoped},
    focused_recipe::MssqlFocusedRecipeKind,
    local_source::Detail,
    read_sources::activity::PAGE_WAIT_TARGETS,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, NestedTexts, OnStandby, OwnRead, ReadId, ReadRow,
        Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    request_work::page_waits::holders::PageTaskHolderObservation,
    rights,
    safety::{Admission, DeclaredSql, activity::page_requests},
    statement_texts::MODULE_NAMES,
};
use culprit_model::{MeasurementScope, Result, SharedResourceKind, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    RecipePurpose,
    activity::{ActivityLock, RequestPoint, RequestSession},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

/// Which task holds the page that a task waits for.
pub struct PageTaskHolders;

impl DeclaredRecipe for PageTaskHolders {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.focused-page-task-holders"),
        version: 11,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        rights: rights::SERVER_STATE,
        without_rights: WithoutRights::Refused,
        // Without the name of the page's object, its number still tells whether the page belongs to the same one. So the holder and
        // what it runs are known all the same.
        parts: &[MODULE_NAMES, OBJECTS],
        limit: CaptureLimit::Source(bounded_budget),
        // The highest number of the measured releases, on a small server.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(94),
            log_writes: AtMost(0),
            memory_grants: AtMost(0),
            at_busy_disk: Some("it says who holds the page that the others wait for"),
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
        serde_json::json!({ "after_task": { "blocking_session_id": 43, "wait_type": "PAGELATCH_EX" } })
    }
}

fn statements(admission: Admission) -> Vec<String> {
    let mut statements = page_requests(admission, sql::point);
    statements.push(participants::checks_with_tasks());
    statements.extend(mapped_pages(admission, 1));
    statements.extend(tempdb_pages());
    statements.extend(pages_elsewhere());
    statements
}

impl OwnRead for PageTaskHolders {
    const SELECTS: Selects = Selects::Focused(MssqlFocusedRecipeKind::PageTaskHolders);
    const SOURCES: &'static [&'static str] = &[PAGE_WAIT_TARGETS.id];
    const READER: Reader = Reader::PageHolders;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for PageTaskHolders {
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

impl<Session: RequestSession, Lock: ActivityLock> ReadRow for PageTaskHolderObservation<RequestPoint<Session, Lock>> {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["page/request/**", "before/holder/request/**", "after/holder/request/**"],
        asked: &[],
        record: |holders, fields| holders.record_definitions(fields),
        mask: |holders, grammar| holders.redact_for_grammar(grammar),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = Self::measured_in;
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.page.as_ref().is_none_or(|page| page.source == PAGE_WAIT_TARGETS.id) && self.is_valid()
    }
}

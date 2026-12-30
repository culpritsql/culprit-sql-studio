//! What the read of the task that holds a page declares.
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::held::page_targets::{
        declared::{OBJECTS, mapped_pages},
        holders::{bounded_budget, sql},
        participants,
    },
    capture_recipes::{CaptureLimit, Reader, Selects},
    dataset::{DatabaseAnalysis, PlainSubject, SAMPLES, Unscoped},
    focused_recipe::MssqlFocusedRecipeKind,
    local_source::Detail,
    read_sources::activity::PAGE_WAIT_TARGETS,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, Lacking, NestedTexts, OwnRead, PartWithRights,
        ReadId, ReadRow, Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    request_work::page_waits::holders::PageTaskHolderObservation,
    rights,
    safety::{Admission, DeclaredSql, activity::page_requests},
    statement_texts::MODULE_NAMES,
};
use culprit_model::{MeasurementScope, Result, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    RecipePurpose,
    activity::{ActivityLock, RequestPoint, RequestSession},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

/// The question names the object of the page. Without the right to see it, nobody can tell whether the page still belongs to it,
/// so nobody asks what the task runs.
const PAGE: PartWithRights = PartWithRights {
    lacks: &[
        Lacking::Field("object"),
        Lacking::Field("object_lookup"),
        Lacking::Field("kind"),
        Lacking::Field("index_operations"),
        Lacking::Field("target_state"),
        Lacking::Field("final_target"),
        // Nobody asks what the holder runs as long as it isn't sure that the page still belongs to the same object.
        Lacking::Field("statement"),
        Lacking::Field("statement_maintenance"),
    ],
    ..OBJECTS
};

/// Which task holds the page that a task waits for.
pub struct PageTaskHolders;

impl DeclaredRecipe for PageTaskHolders {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.focused-page-task-holders"),
        version: 6,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::SERVER_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[MODULE_NAMES, PAGE],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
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
}

fn statements(admission: Admission) -> Vec<String> {
    let mut statements = page_requests(admission, sql::point);
    statements.push(participants::participants_sql());
    statements.extend(mapped_pages(admission, 1));
    statements
}

impl OwnRead for PageTaskHolders {
    const SELECTS: Selects = Selects::Focused(MssqlFocusedRecipeKind::PageTaskHolders);
    const SOURCES: &'static [&'static str] = &[PAGE_WAIT_TARGETS.id];
    const READER: Reader = Reader::PageHolders;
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
    const SCOPE: MeasurementScope = MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.page.as_ref().is_none_or(|page| page.source == PAGE_WAIT_TARGETS.id) && self.is_valid()
    }
}

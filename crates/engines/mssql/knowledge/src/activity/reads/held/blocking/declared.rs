//! What the follow-up on a chain of waiting requests declares.
#[cfg(any(test, feature = "native-test-support"))]
use super::fixture;
use super::{SOURCE, locked_objects, metadata_locks, output_context, participants};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::{
        IdentityDetail, held::telemetry::participants::blocking_budget, page_server_reads::Availability, roster,
    },
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    dataset::PlainSubject,
    local_source::Detail,
    platform::CATALOG_EDITIONS,
    reads::{
        Cost, DeclaredRecipe, Hidden, Lacking, OnStandby, OwnRead, PartWithRights, ReadId, Recipe, Repeats,
        WithoutRights,
    },
    request_work::lock_proof,
    resources::{instance::pressure::instance_pressure_sql, reads::sql::DATABASE},
    rights,
    safety::{Admission, DeclaredSql, activity::chosen_sessions},
    statement_texts,
};
use culprit_model::SharedResourceKind;
use culprit_protocol::{RecipePurpose, recipes::RecipeSubject};

/// What the locked objects and the modules are called. An answer without a name has the statement that shows it to a login
/// with the right.
const NAMES: PartWithRights = PartWithRights {
    rights: rights::DEFINITION,
    hides: &[Hidden::Rows(|row| row.get("index_name").is_some()), Hidden::Column("module_name")],
    lacks: &[Lacking::Field("waited_for"), Lacking::Field("object_lookup"), Lacking::Field("code")],
};

/// Who holds up a request, what they ran and which locks they took.
pub struct BlockingChain;

impl DeclaredRecipe for BlockingChain {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.blocking"),
        version: 7,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: CATALOG_EDITIONS,
        rights: rights::ONE_RUN,
        without_rights: WithoutRights::Refused,
        parts: &[NAMES],
        limit: CaptureLimit::Source(blocking_budget),
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            // The first statements that are compiled make SQL Server bring the statistics of its own catalog up to date, if they
            // are due: it read all of sys.sysrowsets for that, 14 ms, and made new ones for sys.sysclsobjs. Both are written to
            // the log of the database. The runs after it wrote nothing.
            data_reads: AtMost(850),
            log_writes: AtMost(1888),
            // Who waits for whom has to be known during a shortage of query memory too, so no statement here sorts or hashes. A large
            // grant can also make SQL Server say that its memory is low (process_physical_low). Then this read still runs, because
            // that is when it's needed.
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
            statements: |admission, _| Ok(statements(admission)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        fixture::recorded_chain()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "native_type": "LCK_M_SCH_M", "owners": [{ "id": "66" }] })
    }
}

/// Only an instance shows the output of its other sessions and its schema locks.
fn statements(admission: Admission) -> Vec<String> {
    let of_an_instance = RequestFields { page_server_reads: Availability::NotApplicable, statement_names: true };
    let mut statements = vec![roster::query(None)];
    statements.extend(chosen_sessions(admission));
    statements.extend([
        output_context::statement(IdentityDetail::Endpoint, of_an_instance),
        metadata_locks::sql::query(),
        metadata_locks::sql::settled(),
        DATABASE.latest(),
        instance_pressure_sql(),
        participants::participants_sql(),
        statement_texts::client_query(),
        statement_texts::query(),
        lock_proof::sql::query(),
        locked_objects::query(),
    ]);
    statements
}

impl OwnRead for BlockingChain {
    const SELECTS: Selects = Selects::Blocking;
    const SOURCES: &'static [&'static str] = &[SOURCE];
    const READER: Reader = Reader::Blocking;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

//! Where a request was seen, where it may be asked about again, and what an answer from there may show.
use super::*;
use crate::source_read::{ReadAuthority, SameAs};
use culprit_model::{
    DatabaseIdentity, EngineId, NativeActivityIdentity, SharedResourceIdentity, SharedResourceKind,
    plan::PayloadUnavailable,
};

const ENGINE: EngineId = EngineId::from_static("made-up");
const POLLED: &str = "2026-03-04T12:00:00Z";
const READ: &str = "2026-03-04T12:00:05Z";

fn server(name: &str) -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: ENGINE,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("deployment"),
        native: NativeIdentity::new(name),
    }
}

fn run(epoch: &str) -> SourcePartition {
    SourcePartition::InstanceLocal { member: Some(server("one")), epoch: Some(epoch.into()) }
}

fn database(name: &str) -> CollectionTarget {
    DatabaseIdentity::server(ENGINE, name, "db.example.test", 1000, None).into()
}

fn read(target: CollectionTarget, database_writable: Option<bool>) -> NativeReadContext {
    NativeReadContext {
        target,
        partition: run("started"),
        database_writable,
        observed_from: READ.into(),
        observed_until: READ.into(),
    }
}

fn actor() -> ActivityKey {
    ActivityKey {
        session: NativeActivityIdentity { id: "51".into(), generation: "session".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "request".into() }),
        transaction: None,
    }
}

fn no_text() -> DefinitionPayload {
    DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
}

/// The poll of a server knows the role of no database, and a poll of a database that lacks it wasn't read to its end.
#[test]
fn a_request_can_be_asked_about_again_only_with_its_server_and_the_role_of_its_database() {
    let (unnamed, actor) = (SourcePartition::InstanceLocal { member: None, epoch: None }, actor());
    let (of_a_database, of_a_server) = (database("shop"), CollectionTarget::Shared(server("one")));
    let named = run("started");
    for (target, partition, database_writable, is_placed) in [
        (&of_a_database, &named, Some(true), true),
        (&of_a_database, &named, None, false),
        (&of_a_database, &unnamed, Some(true), false),
        (&of_a_server, &named, None, true),
        (&of_a_server, &named, Some(true), false),
    ] {
        let seen = RequestOrigin {
            target,
            partition,
            database_writable,
            observed_at: POLLED,
            actor: &actor,
            statement_identity: None,
            code: None,
        };
        assert_eq!(seen.is_placed(), is_placed, "{target:?} {partition:?} {database_writable:?}");
    }
}

#[test]
fn a_read_answers_about_a_request_of_a_server_only_on_the_same_run_and_only_if_somebody_asked() {
    let (target, actor) = (CollectionTarget::Shared(server("one")), actor());
    let seen_in = |partition| RequestOrigin {
        target: &target,
        partition,
        database_writable: None,
        observed_at: POLLED,
        actor: &actor,
        statement_identity: None,
        code: None,
    };
    let (same, other) = (run("started"), run("started again"));
    let context = read(target.clone(), None);
    let scope = SourceReadExecutionScope::at(ReadAuthority::ReadableSecondary, SameAs::Run, &context).unwrap();
    assert!(seen_in(&same).matches_execution(&scope));
    assert!(!seen_in(&other).matches_execution(&scope), "the numbers of its sessions belong to others now");

    let outcome = |binding| FocusedRequestOutcome { binding, membership: FocusedRequestMembership::Observed };
    let (alone, asked) = (outcome(FocusedRequestBinding::Independent), outcome(FocusedRequestBinding::Matched));
    assert!(alone.fits_context(None, &read(database("shop"), Some(true))), "all requests of one database");
    assert!(!alone.fits_context(None, &context), "no such read looks at a whole server");
    assert!(asked.fits_context(Some(seen_in(&same)), &context));
    assert!(!asked.fits_context(Some(seen_in(&other)), &context));
}

struct Work {
    database: &'static str,
    scope: ActivityScopeBasis,
    actor: ActivityKey,
    statement_identity: NativeIdentity,
    statement: DefinitionPayload,
}

impl RequestWorkEvidence for Work {
    const ENGINE: EngineId = ENGINE;

    fn point_in(&self, _: &NativeReadContext) -> Option<RequestWorkPoint<'_>> {
        Some(RequestWorkPoint {
            database: self.database,
            scope: self.scope,
            statement: &self.statement,
            actor: &self.actor,
            statement_identity: &self.statement_identity,
            observed_at: READ,
        })
    }
}

/// Everybody on a server can be shown after its poll. After the poll of a database, only who works there.
#[test]
fn an_answer_shows_the_work_of_the_database_or_of_the_server_that_was_asked() {
    let shows = |context: &NativeReadContext, database, scope| {
        let (statement_identity, statement) = (NativeIdentity::new("read orders"), no_text());
        let work = Work { database, scope, actor: actor(), statement_identity, statement };
        RequestWorkPoint::in_context(context, &work).is_some()
    };
    let shop = read(database("shop"), Some(true));
    assert!(shows(&shop, "shop", ActivityScopeBasis::RequestDatabase));
    assert!(!shows(&shop, "archive", ActivityScopeBasis::RequestDatabase));
    let everybody = read(CollectionTarget::Shared(server("one")), None);
    assert!(shows(&everybody, "archive", ActivityScopeBasis::InstanceMember));
    assert!(!shows(&everybody, "archive", ActivityScopeBasis::RequestDatabase));
    let engine = EngineId::from_static("another");
    let elsewhere = DatabaseIdentity::server(engine, "shop", "db.example.test", 1000, None).into();
    assert!(!shows(&read(elsewhere, Some(true)), "shop", ActivityScopeBasis::RequestDatabase), "another engine");
}

#[test]
fn work_without_a_database_or_with_a_scope_that_nobody_asks_for_is_none() {
    let is_valid = |database, scope| valid_request_work_fields(POLLED, &actor(), database, scope, &no_text());
    for scope in
        [ActivityScopeBasis::RequestDatabase, ActivityScopeBasis::SessionDatabase, ActivityScopeBasis::InstanceMember]
    {
        assert!(is_valid("shop", scope));
        assert!(!is_valid("", scope) && !is_valid("two\nlines", scope), "{scope:?}");
    }
    assert!(!is_valid("shop", ActivityScopeBasis::OtherDatabase));
}

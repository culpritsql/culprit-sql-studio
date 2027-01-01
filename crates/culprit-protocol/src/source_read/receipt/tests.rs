use super::*;
use crate::{CollectionTarget, SourcePartition, source_read::tests::episode::evidence};
use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};

const ENGINE: EngineId = EngineId::from_static("primary");
const INSTANCES: ReadAuthority = ReadAuthority::LocalOrShared(&[SharedResourceKind::Instance]);

/// A whole server or a node, in this run.
fn read(kind: SharedResourceKind, epoch: &str) -> NativeReadContext {
    let member = SharedResourceIdentity {
        engine: ENGINE,
        kind,
        namespace: NativeIdentity::new("deployment"),
        native: NativeIdentity::new("one"),
    };
    NativeReadContext {
        target: CollectionTarget::Shared(member.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch.into()) },
        database_writable: None,
        observed_from: "2026-11-13T10:00:00Z".into(),
        observed_until: "2026-11-13T10:00:00Z".into(),
    }
}

#[test]
fn a_whole_server_answers_only_a_question_that_may_be_about_one_and_only_in_the_same_run() {
    let mut result = evidence("answer").capture_ref();
    result.source_scope_id = culprit_model::plan::digest(b"question");
    let answers = |authority, epoch| {
        let (original, answer) =
            (read(SharedResourceKind::Instance, "started"), read(SharedResourceKind::Instance, epoch));
        result.follows_local_read(ENGINE, authority, &evidence("poll"), &original, &answer)
    };
    assert!(answers(INSTANCES, "started") && answers(ReadAuthority::ReadableSecondary, "started"));
    assert!(!answers(INSTANCES, "started again"));
    assert!(!answers(ReadAuthority::Local, "started"), "this question is about a database");
}

#[test]
fn an_answer_comes_later_from_the_database_and_the_run_of_the_row() {
    let mut result = evidence("answer").capture_ref();
    result.source_scope_id = culprit_model::plan::digest(b"question");
    // One second of the minute that begins at 12:00.
    let read = |database: &str, epoch: &str, second: u32, database_writable| NativeReadContext {
        target: DatabaseIdentity::server(ENGINE, database, "fixture.invalid", 5432, None).into(),
        observed_from: format!("2026-11-15T12:00:{second:02}Z"),
        observed_until: format!("2026-11-15T12:00:{:02}Z", second + 1),
        database_writable,
        ..read(SharedResourceKind::Node, epoch)
    };
    let follows = |authority, original: &NativeReadContext, execution: &NativeReadContext| {
        result.follows_local_read(ENGINE, authority, &evidence("look"), original, execution)
    };
    for (authority, role) in [(ReadAuthority::Local, Some(true)), (ReadAuthority::Node, None)] {
        let original = read("orders", "started", 10, role);
        assert!(follows(authority, &original, &read("orders", "started", 20, role)));
        for (execution, why) in [
            (read("orders", "started", 5, role), "before the row"),
            (read("another", "started", 20, role), "another database"),
            (read("orders", "started again", 20, role), "another run"),
        ] {
            assert!(!follows(authority, &original, &execution), "{why}");
        }
    }
    let (original, copy) = (read("orders", "started", 10, Some(true)), read("orders", "started", 20, Some(false)));
    assert!(!follows(ReadAuthority::Local, &original, &copy), "another role");
}

/// The redo of a copy belongs to the server that has the copy.
#[test]
fn the_question_about_a_secondary_goes_to_a_whole_server_and_to_no_other_shared_resource() {
    let may_ask = |kind| {
        SourceReadExecutionScope::at(ReadAuthority::ReadableSecondary, SameAs::Run, &read(kind, "started")).is_ok()
    };
    assert!(may_ask(SharedResourceKind::Instance));
    assert!(!may_ask(SharedResourceKind::Node) && !may_ask(SharedResourceKind::Pool));
}

//! Opens each declared read as the collector does, on a node that answers over the wire with the recordings of the read, and
//! checks what every read has to keep. So a new read needs no test here.
use super::{
    YugabyteBinding,
    builtin_safety::policy,
    captures::bind_point,
    focus_fixture::{focus_from, original_source},
    node_work_tests::asked_about,
    recipes::tests::request,
};
use crate::{
    ProviderReadContext, SourceProfileAdmission, TelemetryProvider as _, TelemetryRequest,
    played::{Captured, answered, capture, keeps_its_promises, sources},
    searched::is_searched_for_incidents,
};
use culprit_core::{facts::EngineFact, telemetry::*};
use culprit_model::{DatabaseIdentity, Result, plan::digest, releases::Release};
use culprit_portable_roster::builtin_roster;
use culprit_protocol::{
    CollectionBudget, CollectionTarget,
    connection::ConnectionSpec,
    declared_reads::test_support::{Decisions, Promises},
};
use culprit_yugabyte_knowledge::{
    family::{activity::ActivityRow, scripted::Answers},
    long_waits::{LongWait, WaitedFor, YsqlStorageOperation},
    node_work::{NodeTrouble, NodeWorkRequest},
    reads::{DECLARED_READS, Form, READS, RELEASES, Read, recorded},
};
use culprit_yugabyte_provider::troubles::node_that_answers;

const HOST: &str = "127.0.0.1";

fn target(port: u16) -> CollectionTarget {
    DatabaseIdentity::server(culprit_yugabyte_portable::ID, "shop", HOST, port, None).into()
}

/// What somebody asks who has this recording for the answer.
fn question(read: &Read, recording: usize, port: u16, release: &Release) -> CollectionRequest {
    let budget = read.declared.bounded(&CollectionBudget::upper_limits());
    let asked = match read.form {
        Form::NodeWork => about_a_node(recording, port, release),
        Form::MaintenanceProgress => CollectionRequest {
            selection: CollectionSelection::focused_request_snapshot(
                SnapshotDataset::MaintenanceProgress,
                Box::new(about_a_session(port)),
            ),
            ..request(read, budget.clone())
        },
        _ => request(read, budget.clone()),
    };
    CollectionRequest { budget, ..asked }
}

fn about_a_node(recording: usize, port: u16, release: &Release) -> CollectionRequest {
    let at = |second: &str| format!("2020-01-01T05:59:{second}Z");
    // The last recording is about another node than the one that answers.
    let in_trouble = if recording == 2 { "b".repeat(32) } else { recorded::NODE.into() };
    let wait = LongWait {
        node: recorded::NODE.into(),
        database_oid: recorded::DATABASE.parse().unwrap(),
        query_id: "-42".into(),
        request_id: "12345678-1111-2222-3333-444444444444".into(),
        session_on: None,
        operation: Some(YsqlStorageOperation::Write),
        process: Some(42),
        first: at("10"),
        last: at("40"),
        waited_for: WaitedFor::Storage { node: in_trouble, slow_ms: 30_000 },
        silent: vec![],
        unasked: Default::default(),
    };
    let of_the_wait = NodeWorkRequest::of_wait(&wait).unwrap();
    let asked = match recording {
        0 | 2 => of_the_wait,
        1 => NodeWorkRequest { trouble: NodeTrouble::KilledProcess { query_id: Some("-42".into()) }, ..of_the_wait },
        _ => panic!("nobody has asked for this recording"),
    };
    asked_about(&recorded::context(release, HOST, port), &wait, asked)
}

fn about_a_session(port: u16) -> ActivityRequestFocus {
    let mut source = original_source();
    source.target = target(port);
    source.source = format!("ysql-activity-{}", recorded::NODE);
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { unreachable!() };
    for moment in [&mut snapshot.observed_from, &mut snapshot.observed_until, &mut snapshot.at] {
        *moment = "2020-01-01T05:59:50Z".into();
    }
    snapshot.coverage.source.clone_from(&source.source);
    let grammar = culprit_yugabyte_portable::PROFILE.grammar();
    let actor = ActivityRow::decode(&recorded::actor("42", false), recorded::DATABASE, grammar).unwrap().unwrap();
    let mut actor = bind_point(actor.into_point().unwrap());
    actor.key.session.id = format!("{}/42", recorded::NODE);
    actor.blocking_status = culprit_protocol::ActivityBlockingStatus::Unknown;
    actor.statement_identity.as_mut().unwrap().qualifiers.insert("node".into(), recorded::NODE.into());
    focus_from(&source, actor)
}

/// Asks with the approval of the read if it has one, because then the collector needs it.
async fn captured(read: &'static Read, recording: usize, answers: Answers, release: &Release) -> Result<Captured> {
    let version = format!("15.12-YB-{}.0.0-b1", release.name).leak();
    let (node, unknown) = node_that_answers(version, answers).await;
    let spec = ConnectionSpec {
        host: HOST.into(),
        port: Some(node.port),
        user: Some("culprit".into()),
        password: Some("made up".into()),
        database: Some("shop".into()),
        options: [("sslmode".into(), "disable".into())].into(),
        ..Default::default()
    };
    let owner = builtin_roster().require(&culprit_yugabyte_portable::ID).unwrap();
    let connection = YugabyteBinding::open(&spec, owner, ProviderReadContext::unobserved()).unwrap();
    let request = question(read, recording, node.port, release);
    let approved = policy(&read.declared, super::recipes::selector(read)).map(|policy| {
        let scope = match &request.selection {
            CollectionSelection::SourceRead { execution, .. } => {
                Some(RecipeCostScope::NativeRead((**execution).clone()))
            }
            _ => None,
        };
        SourceProfileAdmission::for_builtin(digest(b"saved route"), policy, scope, request.budget.clone(), || true)
            .unwrap()
    });
    let input = match &approved {
        Some(profile) => TelemetryRequest::Profiled { request: &request, profile },
        None => TelemetryRequest::Ordinary(&request),
    };
    let captured = capture(connection.telemetry_source(input)?, &request).await;
    assert_eq!(unknown.all(), [""; 0], "{} on {} asks more than its recording has", read.declared.id, release.name);
    captured
}

/// Whether the capture says that the node that answered executed it. An approval holds for one node, and the collector drops
/// a page that names another one.
fn names_its_node(read: &Read, capture: &CollectionDescription, release: &Release) -> bool {
    let Some(executed) = capture.observation.snapshot_acquisition_context() else {
        return !(matches!(read.form, Form::Pages(_)) && read.declared.is_guarded());
    };
    executed.partition == recorded::context(release, HOST, 1).partition && capture.partition_is_consistent()
}

/// Everything that is wrong with the read.
async fn play(read: &'static Read, decisions: &mut Decisions) -> Vec<String> {
    let (id, most) = (read.declared.id, read.declared.limit.max_snapshot_rows);
    let (mut promises, mut captures) = (Promises::default(), Vec::new());
    for release in RELEASES {
        for (number, recording) in (read.recordings)().into_iter().enumerate() {
            let on = format!("{id} on {}, recording {number}", release.name);
            let answers = recorded::node(release).or(recording);
            let captured = match captured(read, number, answers, release).await {
                Ok(captured) => captured,
                Err(error) => {
                    promises.capture::<TelemetryRecord>(&on, Err(&error), most);
                    continue;
                }
            };
            // A node doesn't say whether somebody may write to it, so there is no other answer to compare this one with.
            let said = answered(&captured);
            promises.on_standby(&on, read.declared.on_standby, Ok(&said), Ok(&said));
            if !names_its_node(read, &captured.0, release) {
                promises.broken.push(format!("{on}: its capture names another node than the one that answered"));
            }
            let sources: Vec<_> = sources(&captured.0).iter().map(|source| source.source.as_str()).collect();
            let declared = |source: &str| read.declared.sources.iter().any(|name| source.contains(name));
            if !sources.iter().all(|source| declared(source)) {
                promises.broken.push(format!("{on}: its capture has the sources {sources:?}"));
            }
            if is_searched_for_incidents(&DECLARED_READS.questions, id, &captured.0) == Some(false) {
                promises.broken.push(format!("{on}: it shows incidents first, and nobody looks for them there"));
            }
            keeps_its_promises(&mut promises, &on, &captured, (read.declared.sources, most), |fact| match fact {
                EngineFact::Yugabyte(fact) => Some(fact),
                _ => None,
            });
            captures.push(serde_json::to_value(&captured).unwrap());
        }
    }
    let recorded = format!("{:?}", (read.recordings)());
    decisions.played(id, (read.saves)(), &recorded, captures);
    promises.finish(id)
}

#[tokio::test]
async fn the_rows_of_a_declared_read_keep_their_promises() {
    let (mut wrong, mut decisions) = (Vec::new(), Decisions::default());
    for read in READS {
        wrong.extend(play(read, &mut decisions).await);
    }
    wrong.extend(decisions.broken(READS.iter().map(|read| read.declared.id)));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

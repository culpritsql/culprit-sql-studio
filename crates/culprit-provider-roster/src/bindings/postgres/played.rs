//! Opens each read of the table as the collector does, on a server that answers over the wire with the recordings of the
//! read, and checks what every read has to keep. So a new read needs no test here.
use super::{
    PostgresBinding, builtin_safety,
    captures::bind_locked_point,
    fixtures::{focus_from, inspection},
    recipes::{selector, tests::request},
    telemetry::subscription_writers::tests::question_about,
};
use crate::{
    ProviderReadContext, SourceProfileAdmission, TelemetryProvider as _, TelemetryRequest,
    played::{Captured, answered, capture, keeps_its_promises, sources},
    searched::is_searched_for_incidents,
};
use culprit_core::{facts::EngineFact, telemetry::*};
use culprit_model::{Result, plan::digest, releases::Release};
use culprit_portable_roster::{builtin_roster, engine_ids::POSTGRES};
use culprit_postgres_knowledge::{
    family::scripted::Answers,
    fixtures::{scripted::member, server::server, sessions, writer_rows},
    instance::decode_instance,
    reads::{DECLARED_READS, PostgresQuestion, RELEASES, Read, version_of},
    source_question::PostgresPrerequisite,
    transaction_metadata::TransactionMetadataWait,
};
use culprit_postgres_provider::native_test_support::troubles::server_that_answers;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, NativeReadContext,
    connection::ConnectionSpec,
    declared_reads::test_support::{Decisions, Promises},
    secondary_recovery::SecondaryReader,
};

const HOST: &str = "127.0.0.1";

/// A server of one release, and whether it's a standby.
#[derive(Clone, Copy)]
struct Played {
    release: &'static Release,
    standby: bool,
}

impl Played {
    fn version(self) -> u32 {
        version_of(self.release)
    }

    fn answers(self, read: Read) -> Answers {
        read.recorded(self.version(), self.standby).or(server(self.version(), self.standby))
    }

    fn is_approved_for(self, read: Read) -> bool {
        let declared = read.declared();
        declared.is_guarded() && declared.approved().covers(self.release.numbers)
    }
}

/// A request that a poll of this server showed.
struct Seen {
    request: ActivityRequestFocus,
    /// What an approval about the request covers.
    scope: DiagnosticScope,
}

/// What somebody asks who has seen the sessions of this server.
fn question(read: Read, seen: Option<&Seen>) -> CollectionRequest {
    let budget = read.bounded(&CollectionBudget::upper_limits());
    let Some(Seen { request: seen, .. }) = seen else {
        let asked = request(read, budget);
        if matches!(asked.subject, CollectionSubject::Shared { .. }) {
            let resource = decode_instance(&member(HOST)).unwrap().identity;
            return CollectionRequest { subject: CollectionSubject::Shared { resource }, ..asked };
        }
        return asked;
    };
    let context = NativeReadContext {
        target: seen.target.clone(),
        partition: seen.partition.clone(),
        observed_from: seen.original_observed_at.clone(),
        observed_until: seen.original_observed_at.clone(),
        database_writable: seen.database_writable,
    };
    let about = |question, prerequisite| CollectionSelection::SourceRead {
        execution: Box::new(SourceReadExecutionScope::from_context(question, &context).unwrap()),
        focus: Box::new(SourceReadFocus {
            basis: Box::new(seen.parent.clone()),
            target: seen.target.clone(),
            question,
            prerequisite,
        }),
    };
    let selection = match read {
        Read::Blocking => CollectionSelection::focused_blocking(seen.clone()),
        Read::MaintenanceProgress => {
            CollectionSelection::focused_request_snapshot(SnapshotDataset::MaintenanceProgress, seen.clone())
        }
        Read::CurrentRequestWork => {
            CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, seen.clone())
        }
        Read::ReadableSecondaryRecovery => about(
            SourceReadQuestion::ReadableSecondaryRecovery,
            SourceReadPrerequisite::ObservedReadableSecondaryReader(SecondaryReader {
                request: Box::new(seen.clone()),
                seen: None,
            }),
        ),
        Read::TransactionMetadata => about(
            SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
            SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataWait {
                key: seen.original.key.clone(),
                statement_identity: seen.statement_identity.clone().unwrap(),
                mechanism: TransactionMetadataWait::Subtransaction,
            }),
        ),
        Read::SubscriptionWriters => question_about(writer_rows::orders(), context).selection,
        _ => return request(read, budget),
    };
    CollectionRequest { selection, ..request(read, budget) }
}

/// Whether the read is about something that an earlier answer of this server showed.
fn follows_an_answer(read: Read) -> bool {
    !matches!(read, Read::Activity | Read::Jobs | Read::NativeFailures | Read::Page(_))
}

/// A read of a server with these answers, which asks it nothing else. An approved read goes the way of the collector.
async fn captured(read: Read, on: Played, seen: Option<&Seen>, port: u16) -> Result<Captured> {
    let spec = ConnectionSpec {
        engine: Some(POSTGRES),
        host: HOST.into(),
        port: Some(port),
        user: Some("culprit".into()),
        password: Some("made up".into()),
        database: Some("shop".into()),
        options: [("sslmode".into(), "disable".into())].into(),
        ..Default::default()
    };
    let owner = builtin_roster().require(&POSTGRES).unwrap();
    let connection = PostgresBinding::open(&spec, owner, ProviderReadContext::unobserved()).unwrap();
    let request = question(read, seen);
    let policy = on.is_approved_for(read).then(|| builtin_safety::policy(read, selector(read)).unwrap());
    let approved = policy.map(|policy| {
        let scope = match &request.selection {
            CollectionSelection::SourceRead { execution, .. } => {
                Some(RecipeCostScope::NativeRead((**execution).clone()))
            }
            _ => seen.map(|seen| RecipeCostScope::from_diagnostic(&seen.scope, &policy.selector)),
        };
        SourceProfileAdmission::for_builtin(digest(b"saved route"), policy, scope, request.budget.clone(), || true)
    });
    let approved = approved.transpose()?;
    let input = match &approved {
        Some(profile) => TelemetryRequest::Profiled { request: &request, profile },
        None => TelemetryRequest::Ordinary(&request),
    };
    capture(connection.telemetry_source(input)?, &request).await
}

/// One server answers the poll that sees the request, and then the question about it. With the statements that nobody
/// recorded an answer for.
async fn answer(read: Read, on: Played) -> (Result<Captured>, Vec<String>) {
    let sees = if follows_an_answer(read) { sessions::poll(on.version()) } else { Answers::default() };
    let (server, unknown) = server_that_answers(on.answers(read).or(sees)).await;
    let seen = if follows_an_answer(read) {
        let (poll, _) = captured(Read::Activity, on, None, server.port).await.unwrap();
        let waiting = inspection::decode_row(sessions::session("42", on.version()), "16384").unwrap().facts.unwrap();
        let scope = poll.diagnostic_scope().unwrap();
        Some(Seen { request: focus_from(&poll, bind_locked_point(waiting)), scope })
    } else {
        None
    };
    (captured(read, on, seen.as_ref(), server.port).await, unknown.all())
}

/// Everything that is wrong with the read.
async fn play(read: Read, decisions: &mut Decisions) -> Vec<String> {
    let declared = read.declared();
    let answers_a_question = PostgresQuestion::ALL.iter().any(|question| question.dataset().read() == read);
    let (id, most) = (declared.id, if answers_a_question { 1 } else { declared.limit.max_snapshot_rows });
    let (mut promises, mut captures, mut recorded) = (Promises::default(), vec![], String::new());
    for release in RELEASES {
        let version = version_of(release);
        if declared.statements(&version).is_err() {
            continue;
        }
        let mut answers = vec![];
        // A question about a standby needs one that showed the request.
        for standby in [read == Read::ReadableSecondaryRecovery, true] {
            let on = Played { release, standby };
            let named = format!("{id} on {}, {}", release.name, if standby { "a standby" } else { "a primary" });
            recorded.push_str(&format!("{:?}", read.recorded(version, standby)));
            let (captured, unknown) = answer(read, on).await;
            promises.broken.extend(unknown.iter().map(|sql| format!("{named}: its recording has no answer to {sql}")));
            match &captured {
                Ok(captured) => {
                    let sources: Vec<_> = sources(&captured.0).iter().map(|source| source.source.as_str()).collect();
                    if !sources.iter().all(|source| declared.sources.contains(source)) {
                        promises.broken.push(format!("{named}: its capture has the sources {sources:?}"));
                    }
                    if is_searched_for_incidents(&DECLARED_READS.questions, id, &captured.0) == Some(false) {
                        promises
                            .broken
                            .push(format!("{named}: it shows incidents first, and nobody looks for them there"));
                    }
                    keeps_its_promises(&mut promises, &named, captured, (declared.sources, most), |fact| match fact {
                        EngineFact::Postgres(fact) => Some(fact),
                        _ => None,
                    });
                    captures.push(serde_json::to_value(captured).unwrap());
                }
                Err(error) if declared.on_standby.admits(Some(!standby)).is_ok() => {
                    promises.capture::<TelemetryRecord>(&named, Err(error), most);
                }
                Err(_) => {}
            }
            answers.push(captured.map(|captured| answered(&captured)));
        }
        promises.on_standby(
            &format!("{id} on {}", release.name),
            declared.on_standby,
            answers[0].as_ref(),
            answers[1].as_ref(),
        );
    }
    decisions.played(id, read.saves(), &recorded, captures);
    promises.finish(id)
}

#[tokio::test]
async fn the_rows_of_every_read_keep_their_promises() {
    let (mut wrong, mut decisions) = (vec![], Decisions::default());
    for &read in Read::ALL {
        wrong.extend(play(read, &mut decisions).await);
    }
    wrong.extend(decisions.broken(Read::ALL.iter().map(|read| read.declared().id)));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

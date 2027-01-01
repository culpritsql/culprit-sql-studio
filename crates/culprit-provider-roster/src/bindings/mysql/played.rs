//! Plays each read of the table against the servers that its declaration recorded, opened as the host opens it and answered
//! over the driver's own connection. Then it checks what every read has to keep. So a new read needs no test here.
use super::{MysqlBinding, recipe_catalog};
use crate::{
    ProviderReadContext, SourceProfileAdmission, TelemetryProvider, TelemetryRequest,
    played::{Captured, answered, capture, keeps_its_promises, sources},
    replay::captured,
};
use culprit_core::{facts::EngineFact, telemetry::*};
use culprit_model::{Result, SharedResourceIdentity, plan::digest};
use culprit_mysql_knowledge::{
    instance,
    read_request::ReadDeclaration,
    reads::{
        DECLARED, InstanceRead, ReadKind, Recording, TRIED, Tried,
        capture::{profile::check_release, recipes::DECLARED_READS},
        testing::server::READS,
    },
};
use culprit_mysql_provider::troubles::{answers_of, start};
use culprit_native_collector::collector::analytical::test_support::native_capture::OwnedCaptures;
use culprit_portable_roster::{builtin_roster, engine_ids};
use culprit_protocol::{
    CollectionBudget, CollectionSubject,
    connection::ConnectionSpec,
    declared_reads::test_support::{Decisions, Promises},
    recipes::RecipeSubject,
};
use culprit_read::scripted_trouble::{Moment, Running, ServerTime};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

/// What a server has, it has from here on.
const LASTS_FROM: &str = "2026-01-02T12:00:00Z";
/// In seconds.
const BETWEEN_TWO_READS: u32 = 300;

/// What the collector sends, with the approval of the read if it has one for this server.
struct Asked {
    request: CollectionRequest,
    approval: Option<SourceProfileAdmission>,
}

impl Asked {
    fn open(&self, provider: &MysqlBinding) -> Result<Box<TelemetrySource>> {
        let request = &self.request;
        provider.telemetry_source(match &self.approval {
            Some(profile) => TelemetryRequest::Profiled { request, profile },
            None => TelemetryRequest::Ordinary(request),
        })
    }
}

/// What is asked, what an approval of a question about an incident has to be for, and what the collector has read before. It
/// only keeps an answer about an incident together with the read that showed it.
type Question = (CollectionSelection, Option<RecipeCostScope>, OwnedCaptures);

/// A server that answers what a recording says.
struct Played {
    recording: Recording,
    running: Running,
    member: SharedResourceIdentity,
    /// How many seconds have gone by.
    passed: Arc<AtomicU32>,
}

fn began() -> ServerTime {
    LASTS_FROM.parse().unwrap()
}

fn later(seconds: u32) -> Duration {
    Duration::from_secs(seconds.into())
}

impl Played {
    async fn start(recording: &Recording) -> Self {
        // The server has all of its trouble when a plain read comes.
        let passed = Arc::new(AtomicU32::new((READS as u32 - 1) * BETWEEN_TWO_READS));
        let seconds = Arc::clone(&passed);
        let clock = move || Moment {
            now: began() + later(seconds.load(Ordering::Relaxed)),
            lasts_from: began(),
            over_from: began() + later(1_000 * BETWEEN_TWO_READS),
        };
        let server = &recording.server;
        let member = instance::decode_member(server.flavor(), &server.member()).unwrap();
        let running = start(recording.clone(), Arc::new(clock)).await;
        Self { recording: recording.clone(), running, member, passed }
    }

    fn provider(&self) -> MysqlBinding {
        let spec = ConnectionSpec {
            engine: Some(engine_ids::MYSQL),
            host: "127.0.0.1".into(),
            port: Some(self.running.port),
            database: Some("shop".into()),
            user: Some("culprit".into()),
            password: Some("made up".into()),
            options: [("ssl-mode".into(), "DISABLED".into())].into(),
            ..Default::default()
        };
        let owner = builtin_roster().require(&engine_ids::MYSQL).unwrap();
        MysqlBinding::open(&spec, owner, ProviderReadContext::unobserved()).unwrap()
    }

    fn subject(&self, recipe: &RecipeDescriptor) -> CollectionSubject {
        match recipe.subjects.as_slice() {
            [RecipeSubject::Database] => CollectionSubject::Database,
            [RecipeSubject::Shared(_)] => CollectionSubject::Shared { resource: self.member.clone() },
            other => panic!("{} reads {other:?}", recipe.id),
        }
    }

    /// What the collector asks with this read. `None` if nothing on this server leads to its question.
    async fn asked(&self, read: &ReadDeclaration) -> Result<Option<(Asked, OwnedCaptures)>> {
        let recipe = recipe_catalog().into_iter().find(|recipe| recipe.id == read.id).unwrap();
        let plain = |selection| Ok::<_, culprit_model::Error>((selection, None, OwnedCaptures::new()?));
        let (selection, scope, captures) = match &recipe.selector {
            RecipeSelector::Collection(TelemetryCollection::Activity) => plain(CollectionSelection::plain_activity())?,
            RecipeSelector::Collection(TelemetryCollection::DeadlockHistory) => {
                let from = (began() - later(BETWEEN_TWO_READS)).to_rfc3339();
                let until = (began() + later(BETWEEN_TWO_READS)).to_rfc3339();
                plain(CollectionSelection::DeadlockHistory { from, until, after: None })?
            }
            RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset)) => {
                plain(CollectionSelection::plain_snapshot(*dataset))?
            }
            _ => match self.question(&recipe).await? {
                Some(question) => question,
                None => return Ok(None),
            },
        };
        let budget = read.bounded(&CollectionBudget::default());
        let server = &self.recording.server;
        let approval = match recipe.admission.clone() {
            RecipeAdmission::BuiltinSafety(policy)
                if check_release(read.approved, server.flavor(), server.version).is_ok() =>
            {
                let route = digest(b"saved route");
                Some(SourceProfileAdmission::for_builtin(route, *policy, scope, budget.clone(), || true)?)
            }
            _ => None,
        };
        let request = CollectionRequest { subject: self.subject(&recipe), selection, budget };
        Ok(Some((Asked { request, approval }, captures)))
    }

    /// Reads what can open an incident until one asks with this recipe.
    async fn question(&self, asked: &RecipeDescriptor) -> Result<Option<Question>> {
        for id in DECLARED_READS.questions.opening_reads().keys() {
            let opening = DECLARED.iter().find(|read| read.id == *id).unwrap();
            if matches!(opening.kind, ReadKind::Instance(read) if !self.offers(read).await?) {
                continue;
            }
            let Some((opening, mut captures)) = Box::pin(self.asked(opening)).await? else { continue };
            let provider = self.provider();
            for number in 0..READS as u32 {
                self.passed.store(number * BETWEEN_TWO_READS, Ordering::Relaxed);
                let open = |_: &CollectionRequest| opening.open(&provider);
                let captured = captured(&mut captures, "played", opening.request.clone(), open).await?;
                for incident in captures.open_incidents("played", opening.request.subject.clone()).await? {
                    let mut questions = captured.questions(&incident)?.into_iter();
                    if let Some(question) = questions.find(|question| question.selector == asked.selector) {
                        // Nobody asks it before the read has shown the trouble.
                        self.passed.fetch_add(1, Ordering::Relaxed);
                        return Ok(Some((question.selection, Some(question.scope), captures)));
                    }
                }
            }
        }
        Ok(None)
    }

    async fn offers(&self, read: InstanceRead) -> Result<bool> {
        let found = self.provider().0.discover_instance(&CollectionBudget::default(), Ok).await?;
        Ok(found.reads.contains(&read))
    }

    async fn capture(&self, asked: &Asked) -> Result<Captured> {
        capture(asked.open(&self.provider())?, &asked.request).await
    }

    /// Whether the collector keeps the answer too. It compares what the capture says of itself with the approval.
    async fn is_kept(&self, asked: &Asked, captures: &mut OwnedCaptures) -> Result<()> {
        let provider = self.provider();
        let open = |_: &CollectionRequest| asked.open(&provider);
        captured(captures, "played", asked.request.clone(), open).await.map(drop)
    }
}

/// How many rows its capture can have. What an incident asks a server gets one answer, and a server only prints its latest
/// deadlock.
fn most_rows(read: &ReadDeclaration) -> u32 {
    match read.kind {
        ReadKind::GroupMemberLog | ReadKind::ReplicaWriters | ReadKind::ConflictLosers | ReadKind::DeadlockHistory => 1,
        _ => read.bounded(&CollectionBudget::default()).max_snapshot_rows,
    }
}

/// Everything that is wrong with the read.
async fn play(read: &'static ReadDeclaration, tried: &Tried, decisions: &mut Decisions) -> Vec<String> {
    let (mut promises, mut wrong) = (Promises::default(), Vec::new());
    let (mut captures, mut recorded, mut is_approved) = (Vec::new(), String::new(), false);
    for recording in (tried.recordings)() {
        let on = format!("{} on {}", read.id, recording.server.version);
        let primary = Played::start(&recording).await;
        let (asked, mut before) = match primary.asked(read).await {
            Ok(Some(asked)) => asked,
            Ok(None) => {
                wrong.push(format!("{on}: its recording leads to no incident that asks it"));
                continue;
            }
            Err(error) => {
                wrong.push(format!("{on}: its recording can't be read until something asks it: {error:?}"));
                continue;
            }
        };
        is_approved |= asked.approval.is_some();
        let answer = primary.capture(&asked).await;
        if let (Ok(_), Err(error)) = (&answer, primary.is_kept(&asked, &mut before).await) {
            wrong.push(format!("{on}: the collector keeps nothing of it: {error:?}"));
        }
        let mut copy = recording.clone();
        copy.server.is_replica = true;
        let replica = Played::start(&copy).await;
        replica.passed.store(primary.passed.load(Ordering::Relaxed), Ordering::Relaxed);
        let copy = match replica.asked(read).await {
            Ok(Some((asked, _))) => replica.capture(&asked).await,
            _ => {
                wrong.push(format!("{on}: nothing on a replica asks it"));
                continue;
            }
        };
        for server in [&primary, &replica] {
            wrong.extend(server.running.unknown.all().into_iter().map(|sql| format!("{on}: no answer to {sql}")));
        }
        for row in answers_of(&primary.running).values().flatten() {
            recorded.push_str(&row.as_text());
            recorded.push(' ');
        }
        let said = |answer: &Result<Captured>| answer.as_ref().map(answered).map_err(Clone::clone);
        promises.on_standby(&on, tried.on_standby, said(&answer).as_ref(), said(&copy).as_ref());
        let captured = match answer {
            Ok(captured) => captured,
            Err(error) => {
                promises.capture::<TelemetryRecord>(&on, Err(&error), most_rows(read));
                continue;
            }
        };
        let mut shown: Vec<_> = sources(&captured.0).iter().map(|source| source.source.as_str()).collect();
        if shown.is_empty() {
            // The capture of a history has no other one than its own.
            shown.push(captured.0.source.as_str());
        }
        if !shown.iter().all(|source| read.sources.contains(source)) {
            wrong.push(format!("{on}: its capture has the sources {shown:?}"));
        }
        keeps_its_promises(&mut promises, &on, &captured, (read.sources, most_rows(read)), |fact| match fact {
            EngineFact::Mysql(fact) => Some(fact),
            _ => None,
        });
        captures.push(serde_json::to_value(&captured).unwrap());
    }
    if read.is_guarded() && !is_approved {
        wrong.push(format!("{}: no recording is of a server that its approval covers", read.id));
    }
    decisions.played(read.id, (tried.saves)(), &recorded, captures);
    wrong.extend(promises.finish(read.id));
    wrong
}

#[tokio::test]
async fn every_read_saves_what_it_says_and_its_rows_keep_their_promises() {
    let (mut wrong, mut decisions) = (Vec::new(), Decisions::default());
    for (read, tried) in DECLARED.iter().zip(TRIED) {
        assert_eq!(read.id, tried.id);
        wrong.extend(play(read, tried, &mut decisions).await);
    }
    wrong.extend(decisions.broken(DECLARED.iter().map(|read| read.id)));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

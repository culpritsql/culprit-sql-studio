//! Plays each read of SQL Server's table against the servers that its declaration recorded, opened as the host opens it, and
//! checks what every read has to keep. So a new read needs no test here.
mod asked;
mod busy;
mod incidents;
mod parts;
mod query_store;

use super::{scheduled::capture, *};
use crate::{
    mssql::MssqlFact,
    searched::{is_searched_for_incidents, reaches_an_incident},
};
use asked::{asks_about_a_poll, question_of, request};
use culprit_core::{
    facts::EngineFact,
    retained_synthesis::{collected_evidence::analyze_records, operational_reports::explain_records},
    telemetry::{Observation, counter_history_source, diagnostic_original_source_kind},
};
use culprit_model::{
    Error, ErrorCode, SourceOutcome, SourceState, StateSourceCoverage,
    coverage::MissingRight,
    error::{DatabaseFailure, SourceRefusal},
    redact::HiddenValues,
};
use culprit_mssql::{
    capture_recipes::DECLARED_READS,
    reads::{CUSTOMER_VALUE, PagedRead, PointRead, RECORDED_DATABASE, ReadVisitor, SelectedRead, Tried},
    row::{NativeRow, Val, replace},
    session::stops_remaining_reads,
    sources,
    test_support::recorded::PolledIn,
};
use culprit_mssql_provider::{
    MssqlProvider,
    capture_recipes::{CaptureRead, DECLARED, Reader, Uses},
    native_test_support::scripted::recorded::{
        Asked, Lacks, Needed,
        OnlyRead::{IsACopy, IsASnapshot, IsSetSo},
        Product, RealColumns, Recorded, Sent, asks_for_columns, elastic_pool, provider,
    },
};
use culprit_protocol::{
    DefinitionFields, RecipePurpose, SampleHistoryHeader,
    collector_fleet::IntervalDiscoveryRequest,
    declared_reads::test_support::{Answered, Decisions, Promises, is_at, texts_in},
    own_rows::OwnStateRow,
    recipes::RecipeSubject,
    redact::{FactShareDisposition, ShareRows},
    required_answers::RequiredAnswers,
};
use futures_util::FutureExt;
use parts::{Seen, found_out};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    panic::AssertUnwindSafe,
    sync::Mutex,
};

/// What one server answered, and what it was asked.
struct Played {
    answer: culprit_model::Result<(CollectionDescription, Vec<TelemetryRecord>)>,
    asked: Asked,
}

/// Who opens a read. Under the approval of a collector some reads also look at the load.
#[derive(Clone, Copy, Debug)]
enum OpenedBy {
    Somebody,
    ACollector,
}

/// Each server with everybody who can open the read there.
fn opened<'a>(read: &CaptureRead, servers: &'a [Recorded]) -> Vec<(&'a Recorded, OpenedBy)> {
    let is_scheduled = read.builtin_safety && read.purpose.serves(RecipePurpose::Baseline);
    let by = |server: &Recorded| match is_scheduled && scheduled::is_approved(server) {
        true => &[OpenedBy::Somebody, OpenedBy::ACollector][..],
        false => &[OpenedBy::Somebody],
    };
    servers.iter().flat_map(|server| by(server).iter().map(move |&by| (server, by))).collect()
}

async fn play(
    read: &CaptureRead,
    request: &CollectionRequest,
    (server, opened_by): (&Recorded, OpenedBy),
    lacks: Option<&Lacks>,
) -> Played {
    played_by(provider(server, lacks), read, request, (server, opened_by)).await
}

async fn played_by(
    (provider, asked): (MssqlProvider, Arc<Mutex<Asked>>),
    read: &CaptureRead,
    request: &CollectionRequest,
    (server, opened_by): (&Recorded, OpenedBy),
) -> Played {
    let binding = MssqlBinding::bind(provider);
    let source = match opened_by {
        OpenedBy::Somebody => binding.telemetry_source(TelemetryRequest::Ordinary(request)),
        OpenedBy::ACollector => {
            let profile = &builtin_admission(request, || true);
            match &request.selection {
                CollectionSelection::SourceRead { .. } => {
                    binding.telemetry_source(TelemetryRequest::Profiled { request, profile })
                }
                _ => super::scheduled_source(&binding, request, profile),
            }
        }
    };
    let source = match source {
        Ok(source) => source,
        Err(error) => return Played { answer: Err(error), asked: Asked::default() },
    };
    let intervals = match (opened_by, read.reader()) {
        (OpenedBy::ACollector, Reader::QueryHistory) => closed_intervals(&binding).await,
        _ => Ok(()),
    };
    // As the host does. So a refusal names the right that the declaration has for it.
    let mut source = culprit_read::with_declared_rights(source, read.rights.named);
    let answer = AssertUnwindSafe(async {
        intervals?;
        capture(source.as_mut(), request).await
    });
    let answer = answer.catch_unwind().await;
    // The panic's own message says which answer the recording lacks.
    let answer = answer.unwrap_or_else(|_| panic!("{} can't be read from {:?}", read.id, server.product));
    assert_eq!(source.close().await, SourceShutdown::Quiescent, "{}", read.id);
    let asked = std::mem::take(&mut *asked.lock().unwrap());
    Played { answer, asked }
}

/// Before a collector reads an interval, it asks which ones of a window are closed, here one a page.
async fn closed_intervals(binding: &MssqlBinding) -> culprit_model::Result<()> {
    let mut request = IntervalDiscoveryRequest {
        from: "2020-01-01T03:30:00Z".into(),
        until: "2020-01-01T05:00:00Z".into(),
        cursor: None,
        limit: 1,
        budget: CollectionBudget::default(),
    };
    for more in [true, false] {
        request.cursor = binding.telemetry_intervals(&request, None).await?.next_cursor;
        assert_eq!(request.cursor.is_some(), more);
    }
    Ok(())
}

/// Each read of the table with its servers.
fn recorded() -> impl Iterator<Item = (&'static CaptureRead, Vec<Recorded>)> {
    DECLARED.iter().map(|read| (read, Recorded::of(read)))
}

/// What an incident asks about a request that the poll of a whole server saw. `None` for a read without such a question.
pub(in crate::bindings::mssql) async fn asked_after_a_server(
    recipe: &RecipeDescriptor,
    kind: RecipeSubject,
) -> Option<CollectionRequest> {
    let (read, servers) = recorded().find(|(read, _)| read.id == recipe.id).unwrap();
    let is_polled =
        |server: &&Recorded| server.polled == PolledIn::Server && kind.accepts(&server.subject) && server.has_a_poll();
    let server = servers.iter().find(is_polled).filter(|_| recipe.purpose == RecipePurpose::Investigation)?;
    Some(CollectionRequest { budget: recipe.budget.clone(), ..Box::pin(request(read, server)).await })
}

/// What every read sends to a server of one release while its recordings are played.
#[derive(Default)]
pub(in crate::bindings::mssql) struct Statements {
    /// Each statement with the values of a recording and with the reads that send it. Some are for a login that lacks a right.
    pub sent: Vec<(Sent, BTreeSet<&'static str>)>,
    /// Each recording that can't be played on this release, and why.
    pub wrong: Vec<String>,
}

impl Statements {
    fn add(&mut self, read: &'static str, sent: Vec<Sent>) {
        for sent in sent {
            match self.sent.iter_mut().find(|(known, _)| *known == sent) {
                Some((_, reads)) => _ = reads.insert(read),
                None => self.sent.push((sent, BTreeSet::from([read]))),
            }
        }
    }
}

/// `columns` says what a real server answers to a question about its columns. The text that follows is then the one that this
/// server gets, and not one with columns that only the recorded server has.
pub(in crate::bindings::mssql) async fn statements_for(
    major: i64,
    columns: impl AsyncFn(&Sent) -> Option<Vec<NativeRow>>,
) -> Statements {
    statements_of(DECLARED, major, columns).await
}

/// What every read sends to any server of a recording, in Azure or not.
pub(in crate::bindings::mssql) async fn statements_for_everybody() -> Statements {
    let mut statements = Statements::default();
    for (read, servers) in recorded() {
        for server in servers {
            match caught(sent_to(read, &server)).await {
                Ok(sent) => statements.add(read.id, sent),
                Err(why) => statements.wrong.push(format!("{} on {:?}: {why}", read.id, server.product)),
            }
        }
    }
    statements
}

async fn statements_of(
    reads: &'static [CaptureRead],
    major: i64,
    columns: impl AsyncFn(&Sent) -> Option<Vec<NativeRow>>,
) -> Statements {
    let (mut statements, mut real, mut asked) = (Statements::default(), RealColumns::new(), BTreeSet::new());
    for read in reads {
        for mut server in Recorded::of_release(read, major) {
            let sent = loop {
                server = server.with_columns(&real);
                let sent = match caught(sent_to(read, &server)).await {
                    Ok(sent) => sent,
                    Err(why) => {
                        statements.wrong.push(format!("{} on {:?}: {why}", read.id, server.product));
                        break Vec::new();
                    }
                };
                let mut is_another_server = false;
                for question in sent.iter().filter(|sent| asks_for_columns(&sent.sql)) {
                    if asked.insert(question.sql.clone())
                        && let Some(rows) = columns(question).await
                    {
                        real.insert(question.sql.clone(), rows);
                        is_another_server = true;
                    }
                }
                if !is_another_server {
                    break sent;
                }
            };
            statements.add(read.id, sent);
        }
    }
    statements
}

/// Everything that a read sends to this server, whoever opens it and whatever right the login lacks.
async fn sent_to(read: &CaptureRead, server: &Recorded) -> culprit_model::Result<Vec<Sent>> {
    let mut sent = Vec::new();
    for (server, opened_by) in opened(read, std::slice::from_ref(server)) {
        let request = question_of(read, server, None).await?;
        let lacks = server.rights(read);
        for lacks in std::iter::once(None).chain(lacks.iter().map(Some)) {
            sent.extend(play(read, &request, (server, opened_by), lacks).await.asked.sent);
        }
    }
    Ok(sent)
}

/// One recording that can't be played must not hide what is wrong with the others. A release that lacks what the read, or a
/// read before it, asks for is no fault: nobody ever asks it there.
async fn caught<T: Default>(played: impl Future<Output = culprit_model::Result<T>>) -> Result<T, String> {
    match AssertUnwindSafe(played).catch_unwind().await {
        Ok(Err(error)) if error.code == ErrorCode::Unsupported => Ok(T::default()),
        Ok(answer) => answer.map_err(|error| format!("{error:?}")),
        Err(panic) => Err(panic.downcast_ref::<String>().cloned().unwrap_or_else(|| "it panicked".into())),
    }
}

/// The reads that a SQL Server of this release answers, as the recordings have it, and what is wrong with a recording. The
/// others are for another product, or this release lacks what they or the reads before them ask for.
pub(in crate::bindings::mssql) async fn answered_on(major: i64) -> (BTreeSet<&'static str>, Vec<String>) {
    answers_to(OpenedBy::Somebody, major).await
}

/// A collector opens only what it schedules by itself.
async fn answers_to(opened_by: OpenedBy, major: i64) -> (BTreeSet<&'static str>, Vec<String>) {
    let (mut answered, mut wrong) = (BTreeSet::new(), Vec::new());
    let opens = |read: &&CaptureRead| match opened_by {
        OpenedBy::Somebody => true,
        OpenedBy::ACollector => read.builtin_safety && read.purpose == RecipePurpose::Baseline,
    };
    for read in DECLARED.iter().filter(opens) {
        for server in Recorded::of_release(read, major) {
            let answer = caught(async {
                let request = question_of(read, &server, None).await?;
                play(read, &request, (&server, opened_by), None).await.answer.map(|_| true)
            });
            match answer.await {
                Ok(true) => _ = answered.insert(read.id),
                Ok(false) => {}
                Err(why) => wrong.push(format!("{} on {:?}: {why}", read.id, server.product)),
            }
        }
    }
    (answered, wrong)
}

/// The sources of an answer. A read of sessions has one. A history that says nothing about its source has all that it was
/// asked for.
pub(in crate::bindings::mssql) fn sources(
    capture: &CollectionDescription,
) -> Vec<(&str, Option<&StateSourceCoverage>)> {
    fn named(source: &StateSourceCoverage) -> (&str, Option<&StateSourceCoverage>) {
        (source.source.as_str(), Some(source))
    }
    if let Some(snapshot) = capture.observation.snapshot() {
        return snapshot.sources.iter().map(named).collect();
    }
    if let Some(sessions) = capture.observation.activity() {
        return vec![named(&sessions.coverage)];
    }
    match capture.observation.samples() {
        Some(SampleHistoryHeader::BoundedSource { coverage, .. }) => vec![named(coverage)],
        _ => vec![(capture.source.as_str(), None)],
    }
}

/// The archive and the export take it. Without a right the capture says less about its server than usual.
fn is_kept(capture: &CollectionDescription, record: &TelemetryRecord) -> culprit_model::Result<()> {
    record.validate_retained_native_row(capture)?;
    export(capture, record).map(|_| ())
}

/// Why the checks can't use this capture once it's saved, if they read such captures at all.
fn unreadable_for_the_checks(capture: &CollectionDescription, records: &[TelemetryRecord]) -> Option<String> {
    let records: Vec<_> = records.iter().map(|record| export(capture, record)).collect::<Result<_, _>>().unwrap();
    Some(format!("{:?}", analyze_records((capture, &records), None)?.err()?))
}

/// The reports that the app and the archive offer for a capture, and that this one can't make, each with the reason. The
/// findings of the checks count as one of them.
fn unreadable(capture: &CollectionDescription, records: &[TelemetryRecord]) -> BTreeMap<String, String> {
    let reports = explain_records(capture, records).into_iter();
    let reports = reports.filter_map(|(kind, report)| Some((format!("{kind:?}"), format!("{:?}", report.err()?))));
    let findings = unreadable_for_the_checks(capture, records).map(|error| ("Findings".to_owned(), error));
    reports.chain(findings).collect()
}

/// The reports that only the copy can't make. What its primary can't make either isn't about copies.
fn lost_on_the_copy(on: &str, [here, there]: &[BTreeMap<String, String>; 2]) -> Vec<String> {
    let lost = there.iter().filter(|(kind, _)| !here.contains_key(*kind));
    lost.map(|(kind, error)| format!("{on} makes no report {kind}, and its primary does: {error}")).collect()
}

fn export(capture: &CollectionDescription, record: &TelemetryRecord) -> culprit_model::Result<ExportedRecord> {
    let revision = CaptureRevision { outbox_id: "a-test".into(), owner_epoch: "1".into(), sequence: "1".into() };
    let identity = CaptureIdentity { observation_id: "a-recorded-read".into(), revision: Some(revision) };
    ExportedRecord::new(capture, &identity, record.clone())
}

/// The record as an export and every report have it.
fn exported(on: &str, capture: &CollectionDescription, record: &TelemetryRecord) -> TelemetryRecord {
    export(capture, record).unwrap_or_else(|error| panic!("{on}: its row can't be exported: {error:?}")).record
}

/// The reads that show an incident first elsewhere, and on Azure SQL Database never lead to one.
const OPENS_NOTHING_ON_AZURE: [(&str, &str); 2] =
    [("mssql.agent-jobs", "it has no SQL Server Agent"), ("mssql.replication", "it has no availability groups")];

#[tokio::test]
async fn a_read_sends_what_it_declares_and_its_rows_keep_their_promises() {
    let (mut wrong, mut decisions) = (Vec::new(), Decisions::default());
    for (read, servers) in recorded() {
        let id = read.id;
        let declared = read.sql.templates(&request(read, &servers[0]).await.budget).unwrap();
        let declared: Vec<_> = declared.iter().map(|sql| as_declared(sql)).collect();
        let (mut sent, mut filled, mut masked) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let all: BTreeSet<_> = read.sources.iter().copied().collect();
        let (mut reported, mut captures) = (BTreeSet::new(), Vec::new());
        let (mut in_a_database, mut on_a_server) = (false, Vec::new());
        for (server, opened_by) in opened(read, &servers) {
            let on = format!("{id} on {:?} for {opened_by:?}", server.product);
            let request = request(read, server).await;
            let played = play(read, &request, (server, opened_by), None).await;
            let (capture, records) = played.answer.unwrap_or_else(|error| panic!("{on}: {error:?}"));
            // The collector would keep the answer, and nothing would ever open.
            let excused = OPENS_NOTHING_ON_AZURE.iter().filter(|_| server.product.edition() == 5);
            let excused = excused.clone().find(|(read, _)| *read == id).map(|(_, why)| why);
            match (is_searched_for_incidents(&DECLARED_READS.questions, id, &capture), excused) {
                (Some(false), None) => {
                    wrong.push(format!("{on} shows incidents first, and nobody looks for them in its answer"));
                }
                (Some(true), Some(why)) => wrong.push(format!("{on} opens incidents, so {why:?} isn't true any more")),
                _ => {}
            }
            match server.polled {
                PolledIn::Database => in_a_database |= reaches_an_incident(&capture),
                PolledIn::Server if excused.is_none() && !reaches_an_incident(&capture) => on_a_server.push(on.clone()),
                PolledIn::Server => {}
            }
            captures.push(serde_json::to_value((&capture, &records)).unwrap());
            let unused = unreadable_for_the_checks(&capture, &records);
            wrong.extend(unused.map(|error| format!("{on} has an answer that the checks can't read: {error}")));
            let sources: BTreeSet<_> = sources(&capture).into_iter().map(|(source, _)| source.to_owned()).collect();
            // Each server has its own source for a history. A snapshot says also what it didn't get.
            let names_all = capture.observation.samples().is_none() && id != REPORTS_BY_PLATFORM;
            if names_all && !sources.iter().map(String::as_str).eq(all.iter().copied()) {
                wrong.push(format!("{on} reports {sources:?}"));
            }
            reported.extend(sources);
            let mut asked = played.asked.sent;
            // Some statements are for a login that lacks a right.
            for lacks in &server.rights(read) {
                asked.extend(play(read, &request, (server, opened_by), Some(lacks)).await.asked.sent);
            }
            // Only a copy of the database has to say which one it is.
            let copy = server.read_only(IsACopy);
            let of_a_copy = self::request(read, &copy).await;
            asked.extend(play(read, &of_a_copy, (&copy, opened_by), None).await.asked.sent);
            let asked: Vec<_> = asked.iter().map(|sent| as_declared(&sent.sql)).collect();
            for statement in asked.iter().filter(|statement| !declared.contains(statement)) {
                wrong.push(format!("{on} gets a statement that isn't declared:\n{statement}"));
            }
            sent.extend(asked);
            let found_out = found_out(&capture).unwrap_or_default();
            // The read masks these texts before anybody else gets them.
            assert!(!found_out.to_string().contains(CUSTOMER_VALUE), "{on} shows a customer's value: {found_out}");
            // It needs no rows of its own if it has the texts of the requests that the earlier poll saw.
            let answers_the_poll = texts_in(&found_out).values().any(|text| text["state"] == "available");
            let has_none = |(_, source): &(&str, Option<&StateSourceCoverage>)| {
                source.is_some_and(|source| source.state == SourceState::NotApplicable)
            };
            let is_shown = !records.is_empty() || answers_the_poll || self::sources(&capture).iter().all(has_none);
            assert!(is_shown, "{on}: a recording without a row shows nothing");
            let mut keys = BTreeSet::new();
            for record in &records {
                let row = row(&capture, record);
                let is_declared = row.source.is_none_or(|source| read.sources.contains(&source));
                assert!(is_declared, "{on}: the row has another source: {:?}", row.source);
                assert!(keys.insert(row.key.clone()), "{on}: two rows have the same key");
                assert!(record.is_valid(), "{on}: its own row is invalid");
                let shown = serde_json::to_string(&exported(&on, &capture, record)).unwrap();
                assert!(!shown.contains(CUSTOMER_VALUE), "{on} exports a customer's value: {shown}");
                let archived = record.validate_retained_native_row(&capture);
                assert!(archived.is_ok(), "{on}: the archive refuses its own row: {archived:?}");
                let saved = serde_json::to_value(record).unwrap();
                let again: TelemetryRecord = serde_json::from_value(saved.clone()).unwrap();
                assert_eq!(serde_json::to_value(again).unwrap(), saved, "{on}: a saved row comes back as another one");
                let Some(fact) = row.fact else {
                    assert!(!matches!(read.reader(), Reader::Declared(_)), "{on} saved {record:?}");
                    masks_its_texts(&on, server, record, &saved);
                    continue;
                };
                match row.kept_as.key(fact) {
                    Some(own) => assert_eq!(own, row.key, "{on}: the row has another key"),
                    // Other reads fill this fact too, so their captures give it its key.
                    None => assert!(!fact.is_of_a_read(), "{on}: the row has no key"),
                }
                let mut others = KeptAs::ALL.into_iter().filter(|way| *way != row.kept_as);
                let is_kept_once = others.all(|way| way.key(fact).is_none());
                assert!(is_kept_once, "{on}: the archive would also take the row as something else");
                keeps_its_promises(&on, server, &row, &mut masked, &mut filled);
            }
        }
        if !reported.iter().map(String::as_str).eq(all.iter().copied()) {
            wrong.push(format!("{id} declares {all:?}, and its servers report {reported:?}"));
        }
        if in_a_database {
            // The same question after the poll of the whole server would be asked for nothing.
            wrong.extend(
                on_a_server.iter().map(|on| format!("{on} answers a question, and no incident gets the answer")),
            );
        }
        for statement in declared.iter().filter(|statement| !sent.contains(*statement)) {
            wrong.push(format!("{id} declares a statement that no server is sent:\n{statement}"));
        }
        for place in masked.difference(&filled) {
            wrong.push(format!("{id} masks {place}, and no recording has a text there"));
        }
        let recorded: Vec<_> = servers.iter().map(Recorded::everything_said).collect();
        decisions.played(id, (Tried::of(read).saves)(), &recorded.join("\n"), captures);
    }
    wrong.extend(decisions.broken(DECLARED.iter().map(|read| read.id)));
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// Whoever reads "partial" has to learn what can be missing.
#[tokio::test]
async fn a_source_with_only_a_part_says_why() {
    let mut silent = BTreeSet::new();
    for (read, servers) in recorded() {
        for (server, opened_by) in opened(read, &servers) {
            let request = request(read, server).await;
            let rights = server.rights(read);
            for lacks in std::iter::once(None).chain(rights.iter().map(Some)) {
                let Ok((capture, _)) = play(read, &request, (server, opened_by), lacks).await.answer else { continue };
                let partial = sources(&capture).into_iter().filter_map(|(_, coverage)| coverage);
                let without_a_reason = partial.filter(|source| source.lacks_rows_without_a_reason());
                silent.extend(without_a_reason.map(|source| (read.id, source.source.clone())));
            }
        }
    }
    assert!(silent.is_empty(), "these are partial and don't say why: {silent:#?}");
}

/// A live test sends the statements for the release of its server. None may be missing there that a recording sends to a SQL
/// Server of its own of such a release.
#[tokio::test]
async fn a_live_server_gets_every_statement_that_is_for_a_sql_server_of_its_own() {
    let mut live = BTreeSet::new();
    for major in LIVE_RELEASES {
        let statements = statements_for(major, async |_| None).await;
        assert!(statements.wrong.is_empty(), "{}", statements.wrong.join("\n\n"));
        live.extend(statements.sent.into_iter().map(|(sent, _)| as_declared(&sent.sql)));
    }
    let mut missing = Vec::new();
    for (read, servers) in recorded() {
        let is_live = |server: &&Recorded| {
            let release = LIVE_RELEASES.iter().find(|release| Product::of_release(**release) == server.product);
            server.product == Product::SqlServer || release.is_some()
        };
        for server in servers.iter().filter(is_live) {
            let request = request(read, server).await;
            let sent = play(read, &request, (server, OpenedBy::Somebody), None).await.asked.sent;
            let unseen = sent.iter().map(|sent| as_declared(&sent.sql)).filter(|sql| !live.contains(sql));
            missing.extend(unseen.map(|sql| format!("{} on {:?}:\n{sql}", read.id, server.product)));
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n\n"));
}

/// A real server doesn't have every view and column that a recording has. The live test asks it, and then plays the
/// recordings with its answers.
#[tokio::test]
async fn a_text_depends_on_the_columns_that_the_server_itself_has() {
    // The read, what says there that the server has it, what only such a server may be asked for, and what any server is.
    let cases = [
        ("mssql.index-operations", "sequential_option", "i.optimize_for_sequential_key", "s.leaf_insert_count"),
        ("mssql.tuning", "hints", "FROM sys.query_store_query_hints", "sys.query_store_plan "),
        ("mssql.replication", "read_write_routing_column", "ar.read_write_routing_url", "drs.synchronization_state"),
        ("mssql.retained-plans", "last_actual", "sys.dm_exec_query_plan_stats(", "AS last_actual"),
    ];
    for (id, says, only_there, everywhere) in cases {
        let read = DECLARED.iter().find(|read| read.id == id).unwrap();
        let without_it = async |question: &Sent| {
            let server = Recorded::of_release(read, 16).remove(0);
            let rows =
                server.answer(&mut Asked::default(), None, &question.sql, &question.parameters, &question.row_limits);
            let rows = rows.ok()?.pop()?;
            // A server that isn't in a group of replicas, or lets nobody see the names, still says which columns it has.
            let other = [(says, Val::Int(0)), ("hadr_enabled", Val::Int(0)), ("names_visible", Val::Int(0))];
            Some(rows.iter().map(|row| replace(row, &other)).collect())
        };
        let reads = std::slice::from_ref(read);
        let recorded = statements_of(reads, 16, async |_| None).await;
        let real = statements_of(reads, 16, without_it).await;
        let ask_for = |statements: &Statements, part: &str| {
            assert!(statements.wrong.is_empty(), "{id}: {}", statements.wrong.join("\n"));
            statements.sent.iter().any(|(sent, _)| sent.sql.contains(part))
        };
        assert!(ask_for(&recorded, only_there) && ask_for(&recorded, everywhere), "{id}");
        assert!(!ask_for(&real, only_there) && ask_for(&real, everywhere), "{id}");
    }
}

/// The recordings of these have the columns of one release each. An older server gets none of the texts for a newer one.
#[tokio::test]
async fn an_older_server_gets_no_text_with_the_columns_of_a_newer_one() {
    for (id, newer) in [
        ("mssql.tables", "cp.xml_compression_desc\n FROM sys.partitions"),
        ("mssql.indexes", "ic.data_clustering_ordinal AS "),
    ] {
        let read = DECLARED.iter().find(|read| read.id == id).unwrap();
        let of_2017 = async |question: &Sent| {
            let server = Recorded::of_release(read, 14).remove(0);
            let rows =
                server.answer(&mut Asked::default(), None, &question.sql, &question.parameters, &question.row_limits);
            rows.ok()?.pop()
        };
        let reads = std::slice::from_ref(read);
        let recorded = statements_of(reads, 14, async |_| None).await;
        let real = statements_of(reads, 14, of_2017).await;
        let names_it = |statements: &Statements| statements.sent.iter().any(|(sent, _)| sent.sql.contains(newer));
        assert!(names_it(&recorded) && !names_it(&real), "{id}");
        assert!(real.sent.iter().any(|(sent, _)| sent.sql.contains("INSERT @partition ")), "{id}");
    }
}

/// The releases of the servers that the live jobs start.
const LIVE_RELEASES: [i64; 4] = [14, 15, 16, 17];

/// A collector starts these by itself, and nobody has measured on any release what they cost. A new read can't join them:
/// it needs its numbers first.
const STARTED_WITHOUT_NUMBERS: &[&str] = &[
    "mssql.check-constraints",
    "mssql.columns",
    "mssql.foreign-keys",
    "mssql.index-operations",
    "mssql.indexes",
    "mssql.missing-indexes",
    "mssql.partitions",
    "mssql.query-history",
    "mssql.replication",
    "mssql.statistics",
    "mssql.tables",
    "mssql.triggers",
];

/// Not every read asks the list of the approved releases, so this opens each one as a collector does. The numbers of one
/// release count for the others too, until they have their own.
#[tokio::test]
async fn a_read_that_a_collector_starts_on_a_release_has_numbers_or_is_named_as_one_without() {
    let mut started = BTreeSet::new();
    for major in LIVE_RELEASES {
        let (on_this, wrong) = answers_to(OpenedBy::ACollector, major).await;
        assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
        started.extend(on_this);
    }
    let has_numbers = |id: &str| DECLARED.iter().any(|read| read.id == id && read.uses != Uses::UNMEASURED);
    let without: Vec<_> = started.into_iter().filter(|id| !has_numbers(id)).collect();
    assert_eq!(without, STARTED_WITHOUT_NUMBERS);
}

const SOMEBODY: &str = "somebody";
const A_COLLECTOR: &str = "a collector";

/// What not every release answers that Microsoft maintains: who asks, the reads, where nobody gets an answer, and why.
const NOT_ON: &[(&str, &[&str], &[i64], &str)] = &[(
    SOMEBODY,
    &[
        "mssql.focused-page-wait-writers",
        "mssql.focused-shared-tempdb-page-wait",
        "mssql.shared-tempdb-page-wait-targets",
    ],
    &[14],
    "SQL Server 2019 is the first one that says what a page belongs to",
)];

/// The live jobs ask a server only what its release answers, so they don't notice that a read refuses the release.
#[tokio::test]
async fn every_release_answers_what_another_one_answers_or_says_here_why_not() {
    let mut lacking = BTreeMap::<_, Vec<i64>>::new();
    for (asks, opened_by) in [(SOMEBODY, OpenedBy::Somebody), (A_COLLECTOR, OpenedBy::ACollector)] {
        let mut answers = Vec::new();
        for major in LIVE_RELEASES {
            let (answered, wrong) = answers_to(opened_by, major).await;
            assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
            answers.push((major, answered));
        }
        let reads: BTreeSet<_> = answers.iter().flat_map(|(_, answered)| answered.iter().copied()).collect();
        for read in reads {
            let without = answers.iter().filter(|(_, answered)| !answered.contains(read)).map(|(major, _)| *major);
            let without: Vec<_> = without.collect();
            if !without.is_empty() {
                lacking.insert((asks, read), without);
            }
        }
    }
    let named = NOT_ON.iter().flat_map(|(asks, reads, on, _)| reads.iter().map(|read| ((*asks, *read), on.to_vec())));
    let named: BTreeMap<_, _> = named.collect();
    assert_eq!(lacking, named);
}

/// A copy of the database, a snapshot and one that somebody set to read-only have their own sessions, memory and tempdb.
/// What only the primary has is in the declaration of the read, with the reason.
#[tokio::test]
async fn a_database_that_only_can_be_read_answers_as_its_reads_declare() {
    let mut wrong = Vec::new();
    for (read, servers) in recorded() {
        let mut promises = Promises::default();
        let of_one = |(server, opened_by): (&Recorded, OpenedBy)| {
            let on = format!("{} on {:?} for {opened_by:?}", read.id, server.product);
            let nameless = (server.product.edition() == 5).then(|| server.without_replica_id());
            let nameless = nameless.map(|server| (format!("{on}, a tier without IDs"), server, opened_by, IsACopy));
            // Azure has no snapshots of a database.
            let snapshot = (server.product.edition() != 5).then_some(IsASnapshot);
            let all = [IsACopy, IsSetSo].into_iter().chain(snapshot);
            let all = all.map(|why| (format!("{on}, {why:?}"), server.clone(), opened_by, why));
            all.chain(nameless).collect::<Vec<_>>()
        };
        for (on, writable, opened_by, why) in opened(read, &servers).into_iter().flat_map(of_one) {
            let copy = writable.read_only(why);
            let (mut said, mut no_reports) = (Vec::new(), [const { BTreeMap::new() }; 2]);
            for (server, no_reports) in [&writable, &copy].into_iter().zip(&mut no_reports) {
                let request = request(read, server).await;
                let answer = play(read, &request, (server, opened_by), None).await.answer;
                said.push(answer.map(|(capture, records)| {
                    for record in &records {
                        let archived = record.validate_retained_native_row(&capture);
                        assert!(archived.is_ok(), "{on}: the archive refuses its own row: {archived:?}");
                        exported(&on, &capture, record);
                    }
                    *no_reports = unreadable(&capture, &records);
                    Answered::new(sources(&capture).into_iter().filter_map(|(_, coverage)| coverage), &records)
                }));
            }
            wrong.extend(lost_on_the_copy(&on, &no_reports));
            let [here, there] = [&said[0], &said[1]].map(Result::as_ref);
            promises.on_standby(&on, read.on_standby, here, there);
        }
        wrong.extend(promises.broken);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// Their numbers go up from the start of the server. So somebody who doesn't know the start can't compare two answers.
const COUNT_FROM_THE_START: [&str; 4] =
    ["mssql.operational", "mssql.plan-cache-summary", "mssql.query-compilation", "mssql.wait-counters"];

/// Whether a collector would compare this capture with the one before.
fn is_compared(capture: &CollectionDescription) -> bool {
    let context = capture.observation.snapshot_acquisition_context().cloned();
    let context = context.or_else(|| capture.source_read_context().ok());
    counter_history_source(capture) || context.is_some_and(|context| context.has_qualified_local_owner())
}

/// Whether nobody compares this capture with the one before. An incident goes on or ends with it alone, as the one about a
/// queue does, or it answers a question, and then the question decides whether it counts. The incident can only end with a
/// source that has every row, so such a source may be complete, as long as it says that the start is hidden.
fn stands_alone(capture: &CollectionDescription) -> bool {
    capture.observation.source_read_header().is_some()
        || diagnostic_original_source_kind(capture).is_some() && !counter_history_source(capture)
}

/// A login without a role on the server is the usual one in Azure SQL Database, and a pool hides from it when the server was
/// started. A copy still tells it what the primary does. Its rows count for their own time, and each source says which role
/// shows the start.
#[tokio::test]
async fn a_copy_in_a_pool_tells_a_login_without_a_role_as_much_as_the_primary() {
    let (mut wrong, mut needs_the_role, mut counted) = (Vec::new(), BTreeSet::new(), BTreeSet::new());
    for (read, servers) in recorded() {
        let mut promises = Promises::default();
        for (server, opened_by) in opened(read, &servers) {
            let rights = server.rights(read).into_iter();
            for lacks in rights.filter(|lacks| matches!(lacks.needed, Needed::InAPool { .. })) {
                let on = format!("{} for {opened_by:?}", read.id);
                let (mut said, mut no_reports) = (Vec::new(), [const { BTreeMap::new() }; 2]);
                for (server, no_reports) in [server, &server.read_only(IsACopy)].into_iter().zip(&mut no_reports) {
                    let answer = match question_of(read, server, Some(&lacks)).await {
                        Ok(request) => play(read, &request, (server, opened_by), Some(&lacks)).await.answer,
                        Err(no_question) => Err(no_question),
                    };
                    let is_copy = !said.is_empty();
                    said.push(answer.map(|(capture, records)| {
                        if is_copy && COUNT_FROM_THE_START.contains(&read.id) {
                            counted.insert(read.id);
                            let mut all = sources(&capture).into_iter().filter_map(|(_, source)| source);
                            let stands_alone = stands_alone(&capture);
                            let says_all = |source: &StateSourceCoverage| {
                                source.complete_scope && !(stands_alone && source.hidden_start.is_some())
                            };
                            let is_compared = is_compared(&capture) || all.any(says_all);
                            wrong.extend(
                                is_compared.then(|| format!("{on} is compared without the start: {capture:?}")),
                            );
                        }
                        let refused = records.iter().find_map(|record| is_kept(&capture, record).err());
                        wrong.extend(refused.map(|error| format!("{on} has a row that nobody keeps: {error:?}")));
                        *no_reports = unreadable(&capture, &records);
                        let sources: Vec<_> = sources(&capture).into_iter().filter_map(|(_, source)| source).collect();
                        let hidden = sources.iter().filter_map(|source| source.hidden_from());
                        let unnamed = hidden.filter(|hidden| hidden.right.as_deref() != Some(lacks.right.name()));
                        wrong.extend(unnamed.map(|hidden| format!("{on} doesn't name the role: {hidden:?}")));
                        Answered::new(sources, &records)
                    }));
                }
                wrong.extend(lost_on_the_copy(&on, &no_reports));
                match [&said[0], &said[1]].map(Result::as_ref) {
                    [Ok(_), Err(error)] if names(error, &lacks) => _ = needs_the_role.insert(read.id),
                    [here, there] => promises.on_standby(&on, read.on_standby, here, there),
                }
            }
        }
        wrong.extend(promises.broken);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
    assert_eq!(needs_the_role, BTreeSet::new(), "only the primary answers these without the role");
    assert!(counted.into_iter().eq(COUNT_FROM_THE_START), "each of these answers on a copy");
}

/// A collector asks a question under an approval for the place of the report. A read in pages describes itself before its
/// rows, so it has to say by itself which server answers and why that hides its start.
#[tokio::test]
async fn a_question_of_a_collector_is_answered_by_every_server_or_names_the_right_that_is_missing() {
    const HIDDEN: &str = "the right that is missing";
    // The question is about the plan that an earlier answer names, and that answer is refused already.
    const NO_QUESTION: &str = "no question without the right";
    let (mut wrong, mut told) = (Vec::new(), BTreeMap::<_, BTreeSet<_>>::new());
    for (read, servers) in recorded().filter(|(read, _)| read.builtin_safety) {
        for server in servers.iter().flat_map(|server| [server.clone(), server.read_only(IsACopy)]) {
            let hides_its_start = |lacks: &Lacks| matches!(lacks.needed, Needed::InAPool { .. });
            let rights = server.rights(read).into_iter().filter(hides_its_start).map(Some);
            match question_of(read, &server, None).await.map(|request| request.selection) {
                Ok(CollectionSelection::SourceRead { .. }) => {}
                Ok(_) => continue,
                Err(error) => {
                    wrong.push(format!("{} on {:?} leads to no question: {error:?}", read.id, server.product));
                    continue;
                }
            }
            for lacks in std::iter::once(None).chain(rights) {
                let Ok(request) = question_of(read, &server, lacks.as_ref()).await else {
                    told.entry(read.id).or_default().insert(NO_QUESTION);
                    continue;
                };
                let answer = play(read, &request, (&server, OpenedBy::ACollector), lacks.as_ref()).await.answer;
                let tells = match (answer, &lacks) {
                    (Ok(_), None) => "its answer",
                    (Ok(_), Some(_)) => "its answer without the right",
                    (Err(error), Some(lacks)) if names(&error, lacks) => HIDDEN,
                    (Err(error), _) => {
                        wrong.push(format!("{} on {:?} without {lacks:?}: {error:?}", read.id, server.product));
                        continue;
                    }
                };
                told.entry(read.id).or_default().insert(tells);
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
    let expected: [(&str, &[&str]); 6] = [
        ("mssql.current-execution-profile", &["its answer", "its answer without the right"]),
        ("mssql.query-compilation", &["its answer", "its answer without the right"]),
        ("mssql.readable-secondary-recovery", &["its answer"]),
        ("mssql.retained-plans", &["its answer", NO_QUESTION]),
        ("mssql.statement-definitions", &["its answer", HIDDEN]),
        ("mssql.worker-starvation", &["its answer", HIDDEN]),
    ];
    assert_eq!(told, expected.map(|(read, tells)| (read, tells.iter().copied().collect())).into());
}

#[tokio::test]
async fn a_poll_says_when_its_connection_asked_for_a_replica_and_got_the_primary() {
    let (read, servers) = recorded().find(|(read, _)| read.id == "mssql.activity").unwrap();
    for server in &servers {
        for (server, not_a_replica) in [(server.clone(), true), (server.read_only(IsACopy), false)] {
            let request = request(read, &server).await;
            let binding = MssqlBinding::bind(provider(&server, None).0.asking_for_a_replica());
            let mut source = binding.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
            let (poll, _) = capture(source.as_mut(), &request).await.unwrap();
            let coverage = &poll.observation.activity().unwrap().coverage;
            assert_eq!(coverage.not_a_replica, not_a_replica, "{:?}", server.product);
        }
    }
}

/// Its snapshot names only the sources of its own platform, so its servers report them together.
const REPORTS_BY_PLATFORM: &str = "mssql.replication";

/// Some statements compare the number of their database before they read. The declaration has them for the first one, and
/// then the mark with the hash of their text is another one too.
fn as_declared(sql: &str) -> String {
    const OF_THE_FIRST: &str = "database_id<>1 THROW";
    let sql = sql.replace(&format!("database_id<>{RECORDED_DATABASE} THROW"), OF_THE_FIRST);
    if !sql.contains(OF_THE_FIRST) {
        return sql;
    }
    let mut parts = sql.split("/* culprit:template:");
    let beginning = parts.next().unwrap_or_default().to_owned();
    parts.fold(beginning, |text, part| text + part.split_once(" */").map_or(part, |(_, rest)| rest))
}

struct Row<'a> {
    /// `None` if the row doesn't say from which source of its capture it is.
    source: Option<&'a str>,
    key: String,
    /// `None` if the row is in the form that every engine has, such as a session or a counter.
    fact: Option<&'a MssqlFact>,
    kept_as: KeptAs,
}

/// What the archive takes the row as.
#[derive(Clone, Copy, PartialEq)]
enum KeptAs {
    Sample,
    Definition,
    /// What the database says of its tuning.
    State,
}

impl KeptAs {
    const ALL: [Self; 3] = [Self::Sample, Self::Definition, Self::State];

    /// `None` if the archive wouldn't take the row as this.
    fn key(self, fact: &MssqlFact) -> Option<String> {
        match self {
            Self::Sample => fact.sample_key().ok(),
            Self::Definition => fact.definition_key().ok(),
            Self::State => fact.state_row_key(),
        }
    }
}

fn row<'a>(capture: &'a CollectionDescription, record: &'a TelemetryRecord) -> Row<'a> {
    match record {
        TelemetryRecord::Activity(session) => {
            // A capture lists a session once, and each of its requests once, so these two find the row again. The whole
            // native key has the transaction too. A login without the right to see transactions gets the same session
            // without it, and with that key the test would take it for another one.
            let key = serde_json::to_string(&(&session.key.session, &session.key.request)).unwrap();
            Row { source: Some(&capture.source), key, fact: None, kept_as: KeptAs::Sample }
        }
        TelemetryRecord::Operational(Observation { source, key, body, .. }) => {
            let fact = match body {
                ObservationBody::Engine(EngineFact::Mssql(fact)) => Some(fact),
                _ => None,
            };
            Row { source: Some(source.as_str()), key: key.clone(), fact, kept_as: KeptAs::Sample }
        }
        TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
            source,
            key,
            fact: ObjectDefinitionFact::Engine(EngineFact::Mssql(fact)),
            ..
        }) => Row { source: Some(source), key: key.clone(), fact: Some(fact), kept_as: KeptAs::Definition },
        TelemetryRecord::Tuning(state) => {
            let EngineFact::Mssql(fact) = state.fact() else { panic!("another engine has the row {record:?}") };
            Row { source: Some(&state.source), key: state.key(), fact: Some(fact), kept_as: KeptAs::State }
        }
        TelemetryRecord::Replication(replica) => {
            let key = format!("{:?}", record.native_identity());
            Row { source: Some(&replica.source), key, fact: None, kept_as: KeptAs::Sample }
        }
        // Counters, histories and other rows that every engine has. No right changes their name, so the whole native key
        // counts, which is also the one in an export.
        other => {
            let key = format!("{:?}", other.native_identity());
            Row { source: None, key, fact: None, kept_as: KeptAs::Sample }
        }
    }
}

/// The reader of a row that every engine has masks its texts itself, so nobody has to do it later.
fn masks_its_texts(on: &str, server: &Recorded, record: &TelemetryRecord, saved: &Value) {
    assert!(!saved.to_string().contains(CUSTOMER_VALUE), "{on} shows a customer's value: {saved}");
    let is_a_session = matches!(record, TelemetryRecord::Activity(_));
    for (at, text) in texts_in(&saved["data"]) {
        assert!(!is_a_session || is_at("**", &at), "{on}: the row has a text at {at}, and no request has one there");
        let said = text["state"] != "available" || server.said(CUSTOMER_VALUE);
        assert!(said, "{on}: CUSTOMER_VALUE has to be in the texts that the server answered");
    }
}

/// `masked` gets the places that the row declares for a text of the customer, and `filled` those where it has one.
fn keeps_its_promises(
    on: &str,
    server: &Recorded,
    row: &Row<'_>,
    masked: &mut BTreeSet<&'static str>,
    filled: &mut BTreeSet<&'static str>,
) {
    let fact = row.fact.unwrap();
    let saved = serde_json::to_value(fact).unwrap();
    let texts = texts_in(&saved["data"]);
    let mut declared = DefinitionFields::new("");
    fact.record_definitions(&mut declared);
    let declared: BTreeSet<_> = declared.into_references().into_iter().map(|text| text.pointer.to_string()).collect();
    assert_eq!(declared, texts.keys().cloned().collect(), "{on}: the row declares other texts than it has");
    let places = fact.masked_places();
    let undeclared: Vec<_> = texts.keys().filter(|text| !places.iter().any(|place| is_at(place, text))).collect();
    assert!(undeclared.is_empty(), "{on}: the row has texts at {undeclared:?}, and its read declares none there");
    let asked = fact.asked_places();
    for place in places.into_iter().filter(|place| !asked.contains(place)) {
        masked.insert(place);
        assert!(server.said(CUSTOMER_VALUE), "{on}: CUSTOMER_VALUE has to be in the texts that the server answered");
        if texts.iter().any(|(at, text)| is_at(place, at) && text["state"] == "available") {
            filled.insert(place);
        }
    }
    // The decoder can have masked a text already. So each mask gets one that nobody has masked.
    let mut raw = saved;
    for place in fact.masked_places() {
        if let Some(text) = raw.pointer_mut(&format!("/data/{place}/text")) {
            *text = format!("N'{CUSTOMER_VALUE}'").into();
        }
    }
    let mut shown: MssqlFact = serde_json::from_value(raw).unwrap();
    let grammar = culprit_mssql_portable::PROFILE.grammar();
    if row.kept_as == KeptAs::Definition {
        shown.redact_definition(grammar).unwrap()
    } else {
        shown.redact_sample(grammar)
    }
    let shared = RequiredAnswers::<Report>::withdraw_for_sharing(&mut shown, &mut HiddenValues::default());
    assert!(matches!(shared, FactShareDisposition::OutsideSnapshot), "{on}: a shared report has its row");
    let shown = serde_json::to_string(&shown).unwrap();
    assert!(!shown.contains(CUSTOMER_VALUE), "{on} shows a customer's value: {shown}");
}

/// What shares a report. None of these rows gets as far as this.
struct Report;

impl ShareRows for Report {
    type Row = Observation;
    fn observation(&mut self, _: &mut Observation) {}
    fn outcome(&mut self, _: &mut SourceOutcome) {}
}

/// A login that lacks a right leaves a gap that names it. An empty list would look like a healthy server, and an error that
/// ends the session would take the other reads with it.
#[tokio::test]
async fn a_missing_right_leaves_a_gap_that_names_it() {
    let (mut withheld, mut wrong) = (0, Vec::new());
    let mut asked_in_a_pool = BTreeSet::new();
    for (read, servers) in recorded() {
        let mut idle = BTreeSet::new();
        let mut needed = BTreeSet::new();
        let mut found = BTreeMap::new();
        let mut never_played: Vec<_> = Tried::of(read).parts.iter().collect();
        let (mut never_asked, mut answers_without_its_role) = (false, false);
        for (server, opened_by) in opened(read, &servers) {
            // Both answers are to one question.
            let request = request(read, server).await;
            let Played { answer, asked } = play(read, &request, (server, opened_by), None).await;
            let whole = answer.unwrap_or_else(|error| {
                panic!(
                    "{} on {:?} for {opened_by:?}, polled in {:?}: {error:?}",
                    read.id, server.product, server.polled
                )
            });
            if server.is_a_database_in_a_pool() {
                asked_in_a_pool
                    .extend(asked.sent.iter().flat_map(|sent| elastic_pool::read_by(&sent.sql)).map(str::to_owned));
            }
            for lacks in server.rights(read) {
                let on =
                    format!("{} on {:?} for {opened_by:?} without {}", read.id, server.product, lacks.right.name());
                let mut played = play(read, &request, (server, opened_by), Some(&lacks)).await;
                if let Needed::InAPool { for_all, .. } = lacks.needed {
                    let undeclared = |played: &Played| {
                        let roles = played.asked.closed.iter().map(|view| (view, elastic_pool::role(view)));
                        let missing = roles.filter(|(_, role)| !server.declared_in_a_pool(read).contains(role));
                        let said =
                            missing.map(|(view, role)| format!("{on} asks {view} and doesn't declare {}", role.name()));
                        said.collect::<Vec<_>>()
                    };
                    wrong.extend(undeclared(&played));
                    let own_question = match asks_about_a_poll(read, server) {
                        true => Some(question_of(read, server, Some(&lacks)).await.ok()),
                        false => None,
                    };
                    never_asked |= matches!(own_question, Some(None)) && !for_all;
                    // The login can lose the role after the poll. Then a refusal that names it is enough. A poll without the
                    // role leads to a question that has to be answered, or to none.
                    if let (Err(error), Some(own_question)) = (&played.answer, &own_question) {
                        if !names(error, &lacks) || is_bare(error) || stops_remaining_reads(error) {
                            wrong.push(format!("{on} fails with {error:?}, and an earlier poll had the role"));
                        }
                        let Some(request) = own_question else {
                            withheld += 1;
                            continue;
                        };
                        played = play(read, request, (server, opened_by), Some(&lacks)).await;
                        wrong.extend(undeclared(&played));
                    }
                    answers_without_its_role |= played.answer.is_ok() && !matches!(own_question, Some(None));
                }
                if let Ok((capture, records)) = &played.answer {
                    let kept = records.iter().try_for_each(|record| is_kept(capture, record));
                    wrong.extend(kept.err().map(|error| format!("{on} has a row that nobody keeps: {error:?}")));
                }
                let seen = |answer| match lacks.needed {
                    Needed::InAPool { .. } => Seen::in_answer(answer).on_any_run(&Seen::in_answer(&whole)),
                    _ => Seen::in_answer(answer),
                };
                // A statement can ask for something that the read doesn't keep. Without it the answer is still the whole one.
                let is_whole = played.answer.as_ref().is_ok_and(|answer| seen(answer) == seen(&whole));
                if is_whole && matches!(lacks.needed, Needed::InAPool { for_all: true, .. }) {
                    wrong.push(format!("{on} has all of its answer, and the read declares the role for all of it"));
                }
                if !played.asked.withheld
                    || is_whole && !matches!(lacks.needed, Needed::ByParts(_) | Needed::InAPool { .. })
                {
                    let declares_it =
                        !matches!(lacks.needed, Needed::InAPool { .. }) || !server.declared_in_a_pool(read).is_empty();
                    if declares_it {
                        idle.insert((server.product.with_the_same(lacks.right), lacks.right));
                    }
                    continue;
                }
                needed.insert((server.product.with_the_same(lacks.right), lacks.right));
                withheld += 1;
                if let Needed::ByParts(parts) | Needed::InAPool { parts, for_all: false } = &lacks.needed {
                    never_played.retain(|other| !parts.iter().any(|part| std::ptr::eq(*other, *part)));
                    let declared: Vec<_> = parts.iter().flat_map(|part| part.lacks).copied().collect();
                    let missing = match &played.answer {
                        Ok(answer) => {
                            let (missing, wrong) =
                                parts::check(&seen(&whole), &seen(answer), &declared, lacks.right.name());
                            let at = (server.product.with_the_same(lacks.right), lacks.right);
                            let (_, seen) = found.entry(at).or_insert_with(|| (declared, BTreeSet::new()));
                            seen.extend(missing);
                            wrong
                        }
                        Err(error) => vec![format!("fails with {error:?}, although only a part is missing")],
                    };
                    wrong.extend(missing.into_iter().map(|wrong| format!("{on} {wrong}")));
                    continue;
                }
                match played.answer {
                    Err(error) if !names(&error, &lacks) => wrong.push(format!("{on} fails with {error:?}")),
                    Err(error) if is_bare(&error) => wrong.push(format!("{on} only says {:?}", error.message)),
                    Err(error) if stops_remaining_reads(&error) => wrong.push(format!("{on} stops the other reads")),
                    // The host shows the refused read with its right. What its other sources answered would be lost.
                    Err(_) if matches!(lacks.needed, Needed::ByTheRead) && sources(&whole.0).len() > 1 => {
                        wrong.push(format!("{on} fails and loses its other sources"));
                    }
                    Err(_) => {}
                    Ok((capture, _)) => {
                        let sources: Vec<_> = sources(&capture).into_iter().filter_map(|(_, source)| source).collect();
                        // Some sources never claim to be complete. They only have to name the right if it costs something.
                        let before = self::sources(&whole.0);
                        let is_the_same = |gap: &StateSourceCoverage| {
                            before.iter().filter_map(|(_, source)| *source).any(|source| source == gap)
                        };
                        let gaps = sources.iter().filter(|source| !source.complete_scope && !is_the_same(source));
                        let gaps: Vec<_> = gaps.map(|source| source.missing_right.as_ref()).collect();
                        let named = |right: &Option<&MissingRight>| matches!(right, Some(MissingRight::Named { rights }) if has(rights, &lacks));
                        if gaps.is_empty() || !gaps.iter().all(named) {
                            wrong.push(format!("{on} reports {sources:?}"));
                        }
                    }
                }
            }
        }
        for ((product, right), (declared, seen)) in &found {
            for lacking in parts::still_there(declared, seen) {
                wrong.push(format!("{} on {product:?} without {} still has {lacking:?}", read.id, right.name()));
            }
        }
        for (product, right) in idle.difference(&needed) {
            wrong.push(format!("{} on {product:?} declares {}, and no statement needs it", read.id, right.name()));
        }
        if never_asked && !answers_without_its_role {
            wrong.push(format!("{} is never asked in a pool without the role, and it doesn't declare that", read.id));
        }
        for part in never_played {
            wrong.push(format!("{} declares a part, and no recorded server keeps it from a login: {part:?}", read.id));
        }
    }
    let decided: BTreeSet<_> = elastic_pool::decided().map(str::to_owned).collect();
    for view in asked_in_a_pool.difference(&decided) {
        wrong.push(format!("who sees {view} in a pool? The section \"Permissions\" of its page says it"));
    }
    for view in decided.difference(&asked_in_a_pool) {
        wrong.push(format!("no read asks a database in a pool for {view}"));
    }
    assert!(withheld > 0, "no read of the table needs a right");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// They leave out what the login may not see.
const OF_OBJECTS: [&str; 3] = ["sys.objects", "sys.tables", "sys.indexes"];

/// The server doesn't refuse these. So a read that depends on one and doesn't say so would just answer less.
#[tokio::test]
async fn a_read_declares_the_rights_that_the_server_does_not_refuse() {
    let mut wrong = Vec::new();
    for (read, servers) in recorded() {
        let budget = request(read, &servers[0]).await.budget;
        let reads_objects = read.sql.templates(&budget).unwrap().iter().any(|sql| {
            sql.split(|letter: char| !letter.is_ascii_alphanumeric() && !"._".contains(letter))
                .any(|word| OF_OBJECTS.contains(&word))
        });
        let of_objects = |server: &Recorded| server.rights(read).iter().any(|lacks| lacks.right == Lacks::DEFINITION);
        if reads_objects && !servers.iter().any(of_objects) {
            wrong.push(format!("{} reads objects and doesn't declare {}", read.id, Lacks::DEFINITION.name()));
        }
        for server in servers {
            let request = request(read, &server).await;
            let whole = play(read, &request, (&server, OpenedBy::Somebody), None).await;
            let seen = |played: Played| played.answer.as_ref().map(Seen::in_answer).ok();
            let undeclared = server.undeclared(read, &whole.asked.sent);
            let whole = seen(whole);
            for lacks in undeclared {
                if seen(play(read, &request, (&server, OpenedBy::Somebody), Some(&lacks)).await) != whole {
                    wrong.push(format!("{} on {:?} needs {}", read.id, server.product, lacks.right.name()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Whether Culprit refused by itself and says only that something was refused. Nobody knows then what to do about it. If the
/// server refused, its error number stays in the message and the hint names the right.
fn is_bare(error: &Error) -> bool {
    error.message == Error::database(error.code, DatabaseFailure::Permission, None).message
}

fn names(error: &Error, lacks: &Lacks) -> bool {
    let refusal = error.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref());
    match refusal {
        Some(SourceRefusal::MissingRight { rights, .. }) => has(rights, lacks),
        Some(SourceRefusal::UnprovenRun { right: Some(right), .. }) => has(std::slice::from_ref(right), lacks),
        _ => false,
    }
}

fn has(rights: &[String], lacks: &Lacks) -> bool {
    rights.iter().any(|right| right.contains(lacks.right.name()))
}

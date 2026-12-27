use super::*;
use crate::row::Val;
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::ErrorCode;
use culprit_protocol::CollectionStop;

const MODULE: &str = "03000500E1A3B20E";
const BATCH: &str = "020000004B6C2D11";

fn statement(handle: &str, start: u32, end: i32) -> WantedText {
    let identity = crate::request_work::mssql_request_statement_identity(handle, start, end, 5).unwrap();
    WantedText::statement(&identity, 8192).unwrap()
}
fn row(
    ordinal: i64,
    missing: Option<&str>,
    encrypted: Option<bool>,
    bytes: Option<i64>,
    text: Option<&str>,
) -> NativeRow {
    named(ordinal, missing, encrypted, bytes, text, None)
}
fn named(
    ordinal: i64,
    missing: Option<&str>,
    encrypted: Option<bool>,
    bytes: Option<i64>,
    text: Option<&str>,
    module: Option<&str>,
) -> NativeRow {
    let value = |text: Option<&str>| text.map_or(Val::Null, |text| Val::Text(text.into()));
    NativeRow::of(&[
        ("ordinal", Val::Int(ordinal)),
        ("missing", value(missing)),
        ("encrypted", encrypted.map_or(Val::Null, Val::Bool)),
        ("bytes", bytes.map_or(Val::Null, Val::Int)),
        ("payload", value(text)),
        ("module_name", value(module)),
        ("last_handle", Val::Null),
        ("last_database", Val::Null),
    ])
}
fn text(ordinal: i64, text: &str) -> NativeRow {
    row(ordinal, None, Some(false), Some(text.encode_utf16().count() as i64 * 2), Some(text))
}
async fn read(
    reader: &mut FakeRead,
    wanted: &[WantedText],
) -> Result<Vec<std::result::Result<String, PayloadUnavailable>>> {
    Ok(statement_texts(reader, wanted).await?.texts.into_iter().map(|answer| answer.text).collect())
}

#[tokio::test]
async fn one_procedure_that_is_being_changed_costs_only_its_own_text() {
    let wanted = [
        statement(MODULE, 40, 90),
        statement(BATCH, 0, -1),
        WantedText::batch(&CodeIdentity::new(culprit_model::NativeIdentity::new("0200FF")), 100).unwrap(),
        statement(BATCH, 8, 20),
        statement(BATCH, 30, 40),
    ];
    // The answer can come in any order.
    let mut reader = FakeRead::new(vec![Ok(vec![
        row(4, None, None, None, None),
        text(1, "UPDATE dbo.Fälle SET v = 1"),
        row(0, Some("being-changed"), None, None, None),
        row(2, None, Some(true), None, None),
        row(3, None, Some(false), Some(20_000), None),
    ])]);
    let answers = read(&mut reader, &wanted).await.unwrap();
    assert_eq!(reader.calls.len(), 1);
    assert_eq!(
        answers,
        [
            Err(PayloadUnavailable::BeingChanged),
            Ok("UPDATE dbo.Fälle SET v = 1".into()),
            Err(PayloadUnavailable::Encrypted),
            Err(PayloadUnavailable::Oversized),
            Err(PayloadUnavailable::Missing),
        ]
    );
}

#[tokio::test]
async fn the_name_stays_when_the_text_is_held_back() {
    let code = CodeIdentity::new(culprit_model::NativeIdentity::new(MODULE));
    let wanted = [statement(MODULE, 40, 90), WantedText::name(&code).unwrap()];
    let mut reader = FakeRead::new(vec![Ok(vec![
        named(0, Some("being-changed"), None, None, None, Some("dbo.Close day")),
        named(1, Some("not-collected"), None, None, None, Some("dbo.Close day")),
    ])]);
    let answers = statement_texts(&mut reader, &wanted).await.unwrap().texts;
    assert!(answers.iter().all(|answer| answer.module.as_deref() == Some("dbo.Close day")));
    assert_eq!(answers[0].text, Err(PayloadUnavailable::BeingChanged));
    assert_eq!(answers[1].text, Err(PayloadUnavailable::NotCollected));
    let SqlParameter::Text(xml) = &reader.calls[0].parameters[0] else { panic!("the handles are text") };
    assert_eq!(xml.matches(r#"module_database="5" module="246588385""#).count(), 2, "{xml}");
}

/// SQL Server keeps no plan for ALTER TABLE, so its handle begins with 01. It has a text like any other.
#[tokio::test]
async fn the_text_of_a_schema_change_is_read_too() {
    let mut reader = FakeRead::new(vec![Ok(vec![text(0, "ALTER TABLE dbo.Orders ADD note int NULL")])]);
    let wanted = [statement("010005004EDA541420700B590E000000", 0, 68)];
    let answers = read(&mut reader, &wanted).await.unwrap();
    assert_eq!(answers, [Ok("ALTER TABLE dbo.Orders ADD note int NULL".into())]);
}

fn last_batch(began: &str) -> Option<WantedText> {
    let session = NativeActivityIdentity { id: "61".into(), generation: "2026-12-25T15:21:44.2633333".into() };
    WantedText::last_batch(&session, began, "2026-12-25T15:21:45.4", 8192)
}
fn last(ordinal: i64, missing: Option<&str>, text: Option<&str>, handle: Option<&str>) -> NativeRow {
    let value = |text: Option<&str>| text.map_or(Val::Null, |text| Val::Text(text.into()));
    NativeRow::of(&[
        ("ordinal", Val::Int(ordinal)),
        ("missing", value(missing)),
        ("encrypted", Val::Bool(false)),
        ("bytes", text.map_or(Val::Null, |text| Val::Int(text.len() as i64 * 2))),
        ("payload", value(text)),
        ("module_name", Val::Null),
        ("last_handle", value(handle)),
        ("last_database", handle.map_or(Val::Null, |_| Val::Int(5))),
    ])
}

#[test]
fn the_early_lookup_can_read_client_batches_but_no_procedure_or_zero_byte_request() {
    assert!(!statement(MODULE, 0, 10).can_read_client_text());
    assert!(last_batch("2026-12-25T15:21:45.39").unwrap().can_read_client_text());
    let mut statement = statement(BATCH, 0, -1);
    assert!(statement.can_read_client_text());
    statement.limit_bytes(0);
    assert!(!statement.can_read_client_text());
}

#[tokio::test]
async fn the_last_batch_of_an_idle_session_comes_with_its_handle() {
    let wanted = [last_batch("2026-12-25T15:21:45.39").unwrap(), statement(BATCH, 0, -1)];
    let batch = "BEGIN TRAN; ALTER TABLE dbo.Orders ADD note int NULL";
    let handle = "01000500EF53641EB025EF15";
    let mut reader = FakeRead::new(vec![Ok(vec![last(0, None, Some(batch), Some(handle)), text(1, "SELECT 1")])]);
    let answers = statement_texts(&mut reader, &wanted).await.unwrap().texts;
    assert_eq!(answers[0].text, Ok(batch.into()));
    assert_eq!(answers[0].code.as_ref().and_then(|code| code.for_the_server()), Some(handle));
    assert_eq!((answers[1].text.clone(), answers[1].code.clone()), (Ok("SELECT 1".into()), None));
    let SqlParameter::Text(xml) = &reader.calls[0].parameters[0] else { panic!("the sessions are text") };
    let session = "session=\"61\" login=\"2026-12-25T15:21:44.2633333\" began=\"2026-12-25T15:21:45.3900000\" \
                   ended=\"2026-12-25T15:21:45.4000000\" begin=\"0\" end=\"-1\"";
    assert!(xml.contains(session), "{xml}");
    assert_eq!(last_batch("yesterday"), None);
}

/// The other texts stay, and nothing names a batch that the session sent later.
#[tokio::test]
async fn a_session_that_went_on_or_is_hidden_costs_only_its_own_text() {
    let wanted = [last_batch("2026-12-25T15:21:45.39").unwrap(), statement(BATCH, 0, -1)];
    for (native, reason) in [("missing", PayloadUnavailable::Missing), ("restricted", PayloadUnavailable::Restricted)] {
        let mut reader = FakeRead::new(vec![Ok(vec![last(0, Some(native), None, None), text(1, "SELECT 1")])]);
        let answers = statement_texts(&mut reader, &wanted).await.unwrap().texts;
        assert_eq!((answers[0].text.clone(), answers[0].code.clone()), (Err(reason), None));
        assert_eq!(answers[1].text, Ok("SELECT 1".into()));
    }
    let sql = query();
    let place = |part: &str| sql.find(part).unwrap_or_else(|| panic!("{part}"));
    // The handle is read before the last look at the session, and not in the same statement.
    assert!(place("UPDATE t SET handle") < place("SET LOCK_TIMEOUT 0;"));
    assert!(place("SET LOCK_TIMEOUT 0;") < place("SELECT 1 AS still"));
    assert_eq!(sql.matches(STILL_IDLE).count(), 2);
    assert_eq!(sql.matches("NOT IN(229,230,262,297,300,371,15247) THROW").count(), 1);
}

#[tokio::test]
async fn twenty_requests_with_one_statement_ask_for_its_text_once() {
    let wanted = vec![statement(BATCH, 0, -1); 20];
    let mut reader = FakeRead::new(vec![Ok(vec![text(0, "SELECT 1")])]);
    assert_eq!(read(&mut reader, &wanted).await.unwrap(), vec![Ok("SELECT 1".into()); 20]);
    let SqlParameter::Text(xml) = &reader.calls[0].parameters[0] else { panic!("the handles are text") };
    assert_eq!(xml.matches("<text ").count(), 1);
}

#[tokio::test]
async fn texts_behind_the_limit_say_that_nobody_asked() {
    let wanted = (0..MAX_TEXTS as u32 + 2).map(|at| statement(BATCH, at * 2, -1)).collect::<Vec<_>>();
    let mut reader = FakeRead::new(vec![Ok((0..MAX_TEXTS as i64).map(|at| text(at, "SELECT 1")).collect())]);
    let answers = read(&mut reader, &wanted).await.unwrap();
    assert_eq!(answers.len(), wanted.len());
    assert!(answers[..MAX_TEXTS].iter().all(Result::is_ok));
    assert_eq!(answers[MAX_TEXTS..], [Err(PayloadUnavailable::NotCollected), Err(PayloadUnavailable::NotCollected)]);
    assert!(read(&mut FakeRead::new(vec![]), &[]).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_change_that_begins_in_the_middle_of_the_read_gets_a_second_try_and_no_third() {
    let timeout = || Err(refusal(ErrorCode::Timeout, 1222));
    let mut reader = FakeRead::new(vec![timeout(), Ok(vec![row(0, Some("being-changed"), None, None, None)])]);
    let wanted = [statement(MODULE, 0, -1)];
    assert_eq!(read(&mut reader, &wanted).await.unwrap(), [Err(PayloadUnavailable::BeingChanged)]);
    let mut reader = FakeRead::new(vec![timeout(), timeout()]);
    assert_eq!(read(&mut reader, &wanted).await.unwrap(), [Err(PayloadUnavailable::SourceUnavailable)]);
}

/// The answer behind the error is what a second query would get.
#[tokio::test]
async fn nothing_but_a_refused_schema_lock_sends_the_read_again() {
    let wanted = [statement(BATCH, 0, -1)];
    let queries_after = async |error: ReadError| {
        let mut reader = FakeRead::new(vec![Err(error), Ok(vec![text(0, "SELECT 1")])]);
        let _ = statement_texts(&mut reader, &wanted).await;
        reader.calls.len()
    };
    assert_eq!(queries_after(refusal(ErrorCode::Timeout, 1222)).await, 2);
    for code in [297, 300, 371] {
        assert_eq!(queries_after(refusal(ErrorCode::PermissionDenied, code)).await, 1, "missing right {code}");
    }
    assert_eq!(queries_after(refusal(ErrorCode::Timeout, 1205)).await, 1, "another error of the same class");
    for stop in [CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed, CollectionStop::QueryLimit] {
        assert_eq!(queries_after(ReadError::Stopped(stop)).await, 1, "{stop:?}");
    }
}

#[tokio::test]
async fn a_refused_read_names_the_right_and_a_lost_session_ends_the_series() {
    let wanted = [statement(BATCH, 0, -1)];
    let mut reader = FakeRead::new(vec![Err(refusal(ErrorCode::PermissionDenied, 300))]);
    let answer = statement_texts(&mut reader, &wanted).await.unwrap();
    assert_eq!(
        (answer.texts[0].text.clone(), answer.failed),
        (Err(PayloadUnavailable::Restricted), Some(MissingReason::Refused { code: ErrorCode::PermissionDenied }))
    );
    let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::TimedOut))]);
    let late = statement_texts(&mut reader, &wanted).await.unwrap();
    assert_eq!(
        (late.texts[0].text.clone(), late.failed),
        (Err(PayloadUnavailable::NotInTime), Some(MissingReason::NotInTime))
    );
    let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::QueryLimit))]);
    let unasked = statement_texts(&mut reader, &wanted).await.unwrap();
    assert_eq!(
        (unasked.texts[0].text.clone(), unasked.failed),
        (Err(PayloadUnavailable::NotCollected), Some(MissingReason::LimitReached))
    );
    let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed))]);
    assert!(read(&mut reader, &wanted).await.is_err());
    assert_eq!(reader.calls.len(), 1);
}

#[tokio::test]
async fn a_text_that_lost_a_part_on_its_way_is_no_text() {
    let mut reader = FakeRead::new(vec![Ok(vec![
        row(0, None, Some(false), Some(100), Some("SELECT 1")),
        row(1, Some("something new"), None, None, None),
        text(2, "SELECT 2"),
    ])]);
    let wanted = [statement(BATCH, 0, -1), statement(BATCH, 2, -1), statement(BATCH, 4, -1)];
    let lost = Err(PayloadUnavailable::SourceUnavailable);
    assert_eq!(read(&mut reader, &wanted).await.unwrap(), [lost.clone(), lost, Ok("SELECT 2".into())]);
}

/// The statement that follows in the same batch, and every later one of the session, must wait as long as before.
#[test]
fn every_way_out_of_the_probe_sets_the_wait_for_a_lock_back() {
    let sql = query();
    let (before, probing) = sql.split_once("SET LOCK_TIMEOUT 0;").unwrap();
    assert!(!before.contains("dm_exec_sql_text"), "a text that is read before the short wait would hang");
    let back = format!("SET LOCK_TIMEOUT {}; ", crate::session::LOCK_WAIT_AFTER_A_GUARD_MS);
    assert!(probing.contains(&format!("IF ERROR_NUMBER()<>1222 BEGIN {back}THROW; END;")));
    let (_, after) = probing.rsplit_once("END CATCH;\n").unwrap();
    assert!(after.starts_with(back.trim_end()), "{after}");
    assert_eq!(probing.matches("THROW").count(), 1);
    assert_eq!(sql.matches("SET LOCK_TIMEOUT 0;").count(), 1);
    // A change can begin after the probe. The texts wait only shortly for it, and the wait is set back once more.
    assert!(sql.contains("\nSET LOCK_TIMEOUT 100;\nSELECT /* culprit */"));
    assert!(sql.ends_with(back.trim_end().trim_end_matches(';')));
}

/// The same read answers while sessions wait for memory. SQL Server would give a sort or a hash its memory first.
#[test]
fn the_read_asks_for_no_memory() {
    let sql = query();
    for sorts in ["DISTINCT", "ORDER BY", "GROUP BY", "UNION", "STRING_AGG"] {
        assert!(!sql.contains(sorts), "{sorts}");
    }
    assert!(sql.contains("OPTION(MAXDOP 1,LOOP JOIN);\nSET LOCK_TIMEOUT"));
}

#[tokio::test]
async fn client_sql_precedes_module_details_and_survives_their_refusal() {
    let waiting = statement(BATCH, 0, -1);
    let module = statement(MODULE, 4, 22);
    let wanted = [waiting.clone(), module, waiting];
    let mut reader = FakeRead::new(vec![
        Ok(vec![text(0, "UPDATE t SET id=2"), row(1, Some("not-collected"), None, None, None)]),
        Err(refusal(ErrorCode::PermissionDenied, 300)),
    ]);
    let answer = participant_texts(&mut reader, &wanted).await.unwrap();
    assert_eq!(answer.texts[0].text.as_deref(), Ok("UPDATE t SET id=2"));
    assert_eq!(answer.texts[0], answer.texts[2]);
    assert_eq!(answer.texts[1].text, Err(PayloadUnavailable::Restricted));
    assert_eq!(answer.failed, Some(MissingReason::Refused { code: ErrorCode::PermissionDenied }));
    assert_eq!(reader.queries(), MOST_QUERIES);
    let client = &reader.calls[0].sql;
    assert!(client.contains(
        "sys.dm_exec_sql_text(CASE WHEN t.largest>0 AND t.handle NOT LIKE '03%' THEN CONVERT(varbinary(64),t.handle,2) END)"
    ));
    for optional in ["sys.objects", "sys.schemas", "OBJECT_NAME(", "sys.dm_tran_locks", "sys.dm_exec_query_plan"] {
        assert!(!client.contains(optional), "{optional}");
    }
    let SqlParameter::Text(selectors) = &reader.calls[1].parameters[0] else { panic!("text selectors") };
    assert!(selectors.contains(MODULE) && !selectors.contains(BATCH));
}

#[tokio::test]
async fn a_module_may_use_only_the_attempt_left_by_the_client_read() {
    let wanted = [statement(BATCH, 0, -1), statement(MODULE, 2, 20)];
    let mut reader = FakeRead::new(vec![Ok(vec![text(0, "SELECT 1")]), Err(refusal(ErrorCode::Timeout, 1222))]);
    let read = participant_texts(&mut reader, &wanted).await.unwrap();
    assert_eq!(reader.queries(), MOST_QUERIES);
    assert_eq!(read.texts[0].text.as_deref(), Ok("SELECT 1"));
    assert!(read.texts[1].text.is_err());
    assert!(read.failed.is_some());
}

#[tokio::test]
async fn a_later_idle_module_must_still_match_the_observed_batch() {
    let wanted = [last_batch("2026-12-25T15:21:45.39").unwrap()];
    for (after, expected) in [(MODULE, Ok("SELECT 1")), ("03000500FEA3B20E", Err(PayloadUnavailable::Missing))] {
        let mut reader = FakeRead::new(vec![
            Ok(vec![last(0, Some("not-collected"), None, Some(MODULE))]),
            Ok(vec![last(0, None, Some("SELECT 1"), Some(after))]),
        ]);
        let answer = participant_texts(&mut reader, &wanted).await.unwrap();
        assert_eq!(answer.texts[0].text.as_deref(), expected.as_ref().copied());
        assert_eq!(answer.texts[0].code, mssql_text_identity(MODULE, 5));
        assert_eq!(reader.queries(), MOST_QUERIES);
    }
}

#[tokio::test]
async fn neither_client_sql_nor_a_module_can_come_from_a_replacement_connection() {
    let wanted = [statement(BATCH, 0, -1), statement(MODULE, 4, 22)];
    for change_at in [1, 2] {
        let answers = vec![
            Ok(vec![text(0, "SELECT 1"), row(1, Some("not-collected"), None, None, None)]),
            Ok(vec![text(0, "SELECT 2")]),
        ];
        let mut reader = FakeRead::new(answers).with_generation(1).change_generation_at(change_at);
        let error = participant_texts(&mut reader, &wanted).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(reader.queries(), change_at);
    }
}

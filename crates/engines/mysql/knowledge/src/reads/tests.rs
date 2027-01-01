//! `dev/shared_check_trial.py --of captured_read_trial/mysql` counts the edits of a new read and compiles nothing. So its
//! read is compiled here.
use super::*;
use crate::{
    own_scans::ServerAnalysis,
    read_request::{checked, never_checked},
    reads::{
        session::{Rec, Value},
        sources::{NAMED, SCAN_SOURCES},
        testing::{Read, complete, server::Moment},
    },
};
use culprit_model::Source;
use culprit_protocol::{
    CollectionBudget, CollectionStop, declared_reads::test_support::Decisions, saved_scan::ScanUse,
};

mod live;
mod rows;
#[path = "../../../../../../dev/captured_read_trial/mysql/read.rs"]
mod trial;
use trial::{MysqlPreparedStatement, PreparedStatements};

/// Only a row of the table gives a read its place. This read has none, so it takes another one's.
impl Listed for PreparedStatements {
    const NAME: InstanceRead = InstanceRead::SessionMemory;
    const DATASET: DatasetFields<MysqlCaptureDataset> = DatasetFields::Native(MysqlCaptureDataset::SessionMemory);
    const SOURCES: &'static [&'static str] = &[Self::SAVED.source];
    fn into_fact<Row, Read, Focus>(_: Self::Row) -> MysqlFact<Row, Read, Focus> {
        unreachable!("nobody saves a row of the trial")
    }
    fn freeze(_: RowsFrame<Self::Row>) -> FrozenRows {
        unreachable!("nobody saves a row of the trial")
    }
}

/// Workspace refuses a capture that still awaits its check. With that answer the trial would count too few edits.
#[test]
fn the_read_of_the_trial_could_be_merged() {
    let read = const { ReadDeclaration::of_rows::<PreparedStatements>() };
    assert_eq!((read.id, read.repeats.seconds()), ("mysql.prepared-statements", Some(3600)));
    assert!(!matches!(PreparedStatements::READ_BY, ScanUse::AwaitsCheck(_) | ScanUse::NotCollected));
}

impl CheckedRow for MysqlPreparedStatement {
    const SOURCE: &'static Source = &Source {
        name: PreparedStatements::SAVED.source,
        reads: Source::BY_NAME,
        delivers: &[],
        needs: PreparedStatements::RECIPE.rights,
    };
    fn subject_key(&self) -> String {
        self.statement_id.clone()
    }
}

/// So a finding about the rows of a read needs no other line in the table.
#[test]
fn a_read_says_itself_that_a_check_looks_at_its_rows() {
    const SOURCES: &[&str] = PreparedStatements::SOURCES;
    let analysis = ServerAnalysis::TheRowItself(CheckedRows::of::<MysqlPreparedStatement>());
    let read_by = move || ScanUse::Read(analysis);
    assert_eq!(checked(read_by(), SOURCES), Some(CheckedRows::of::<MysqlPreparedStatement>()));
    assert_eq!(checked(PreparedStatements::READ_BY, SOURCES), None);
    assert_eq!(analysis.supplies().iter().map(|source| source.name).collect::<Vec<_>>(), SOURCES);
    // Its check would wait for a source that never comes, or for a row that no scan asks for.
    assert!(std::panic::catch_unwind(|| checked(read_by(), &["another source"])).is_err());
    assert!(std::panic::catch_unwind(|| never_checked(read_by(), SOURCES)).is_err());
}

/// The answers of a server to the whole read, one after the other.
fn answers<R: PointRead>(recording: &Recording) -> Vec<Result<Vec<Rec>>> {
    let version = recording.server.version;
    let server = capture::recipes::Server { flavor: Flavor::of_version(version), version };
    let answer = |at: Moment| move |sql: &String| Ok(recording.answer(sql, at).unwrap_or_else(|| panic!("{sql}")));
    let proof = R::Proof::statements(server);
    let (from, until) = (Moment::default(), Moment { millisecond: 800, ..Moment::default() });
    let rows = (R::RECIPE.statements)(server).unwrap();
    proof.iter().map(answer(from)).chain(rows.iter().map(answer(from))).chain(proof.iter().map(answer(until))).collect()
}

fn asked<R: PointRead>(answers: Vec<Result<Vec<Rec>>>, limit: usize) -> Result<RowsFrame<R::Row>> {
    complete(captured::<R>(&mut Read::with(answers), limit, None)).map(|found| found.frame)
}

#[test]
fn the_read_of_the_trial_saves_what_it_says() {
    let mut decisions = Decisions::default();
    let id = PreparedStatements::RECIPE.id.name();
    for recording in PreparedStatements::recordings() {
        let frame = asked::<PreparedStatements>(answers::<PreparedStatements>(&recording), 10).unwrap();
        let captures = vec![serde_json::to_value(&frame.rows).unwrap()];
        decisions.played(id, PreparedStatements::saves(), &format!("{recording:?}"), captures);
    }
    assert_eq!(decisions.broken([id]), [""; 0]);
}

/// A server that restarts meanwhile, or another one behind the same address, has nothing to do with the rows.
#[test]
fn rows_belong_to_the_server_that_answers_before_and_after_them() {
    let [recording, _] = PreparedStatements::recordings().try_into().unwrap();
    let whole = || answers::<PreparedStatements>(&recording);
    let statements = whole().len();
    assert_eq!(asked::<PreparedStatements>(whole(), 10).unwrap().rows.len(), 2);
    for (at, changed, value) in [
        (statements - 3, "version", "8.4.7".into()),
        (statements - 2, "server_uuid", "f54a461c-0001-4000-8000-000000000002".into()),
        (statements - 1, "uptime", Value::UInt(5)),
    ] {
        let mut answers = whole();
        let Ok(rows) = &mut answers[at] else { panic!() };
        *rows = rows.iter().map(|row| row.with_fields(&[(changed, value.clone())])).collect();
        let error = asked::<PreparedStatements>(answers, 10).err().unwrap();
        assert_eq!(error.detail, CollectionStop::SourceChanged.error().detail, "{changed}");
    }
}

/// One row more than the limit shows that the server has others.
#[test]
fn a_list_says_when_the_server_had_more_rows() {
    let [recording, _] = PreparedStatements::recordings().try_into().unwrap();
    let with = |rows: u64, limit| {
        let mut answers = answers::<PreparedStatements>(&recording);
        let at = answers.len() / 2;
        let Ok(found) = &mut answers[at] else { panic!() };
        let row = found.pop().unwrap();
        *found = (0..rows).map(|thread| row.with_fields(&[("thread_id", Value::UInt(thread))])).collect();
        let frame = asked::<PreparedStatements>(answers, limit).unwrap();
        (frame.rows.len(), frame.coverage.why_partial.is_some() || frame.coverage.stopped.is_some())
    };
    assert_eq!(with(3, 3), (3, false));
    assert_eq!(with(3, 2), (2, true));
    assert!(asked::<PreparedStatements>(answers::<PreparedStatements>(&recording), 0).is_err());
}

/// The setup of a session takes seven statements. Then come the proof, which a host asks for three times, and the rows.
#[test]
fn a_point_read_has_room_for_three_proofs_and_keeps_every_smaller_limit() {
    let large = at_most::<128>(&CollectionBudget::upper_limits());
    large.validate().unwrap();
    assert_eq!((large.max_queries, large.max_snapshot_rows, large.page_rows), (24, 128, 128));
    assert_eq!((large.page_bytes, large.total_bytes), (1024 * 1024, 8 * 1024 * 1024));
    assert_eq!((large.statement_timeout_ms, large.total_timeout_ms), (2_000, 10_000));
    let small = CollectionBudget {
        max_snapshot_rows: 1,
        page_rows: 1,
        max_queries: 1,
        page_bytes: 1024,
        total_bytes: 2048,
        max_sql_bytes: 1024,
        max_plan_bytes: 1024,
        max_pages: 1,
        statement_timeout_ms: 1,
        total_timeout_ms: 2,
    };
    small.validate().unwrap();
    assert_eq!(at_most::<128>(&small), small);
}

/// A scan has a name for a source, or the list of the others has it once.
#[test]
fn no_source_of_the_table_is_forgotten_or_named_twice() {
    let times = |source: &str| SCAN_SOURCES.others.iter().filter(|other| **other == source).count();
    let is_wrong = |source: &&&str| times(source) != usize::from(!NAMED.accounts_for(source));
    let wrong: Vec<_> = DECLARED.iter().flat_map(|read| read.sources).filter(is_wrong).collect();
    assert!(wrong.is_empty(), "{wrong:?} in {:?}", SCAN_SOURCES.others);
}

/// The type decides, not what a recording has there, so a place that is mostly empty counts too.
/// `dev/generated_bindings.py` runs this, because only there the types say what they look like.
#[ts_rs::writer]
#[test]
fn a_row_declares_every_place_that_can_hold_a_text_of_the_customer() {
    use crate::activity::MysqlActivityPoint as Request;
    use culprit_protocol::declared_reads::test_support::contracts::says_what_it_masks;
    macro_rules! rows {
        (
            point { $($dataset:ident = $read:ty => $fact:ident($row:ty);)* }
            common { $($common:ident = $common_read:ty => $common_fact:ident($common_row:ty);)* }
            server { $($server:ident = $server_read:ty => $server_fact:ident($server_row:ty);)* }
            own { $($own:ident = $own_read:ty => $($own_fact:ident($own_row:ty)),*;)* }
            shared { $($shared:ident = $shared_read:ty => $($shared_fact:ident($shared_row:ty)),*;)* }
            paged { $($paged:ty;)* }
        ) => {
            $(says_what_it_masks::<$row, Request>();)*
            $(says_what_it_masks::<$common_row, Request>();)*
            $(says_what_it_masks::<$server_row, Request>();)*
            $($(says_what_it_masks::<$own_row, Request>();)*)*
            $($(says_what_it_masks::<$shared_row, Request>();)*)*
        };
    }
    every_read! { rows }
    says_what_it_masks::<trial::MysqlPreparedStatement, Request>();
}

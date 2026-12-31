//! What SQL Server answers to the reads that a user gets without a schedule of their own. Each read has a recording beside
//! its declaration, so a new read needs nothing here.
use chrono::{DateTime, DurationRound, NaiveDateTime, TimeDelta, Utc};
use culprit_mssql::{
    capture_recipes::{CaptureRead, DECLARED},
    reads::RECORDED_DATABASE,
    row::{NativeRow, Val, replace},
    sql_parameter::SqlParameter,
    test_support::recorded::{Asked, RECORDED_AT, Recorded},
};
use culprit_protocol::{CollectionBudget, CollectionSubject, RecipePurpose};
use std::collections::BTreeMap;

/// The polls and the histories. The scripted server makes their rows.
const SCRIPTED: [&str; 4] = ["mssql.activity", INSTANCE_ACTIVITY, "mssql.query-history", "mssql.deadlock-history"];
const INSTANCE_ACTIVITY: &str = "mssql.instance-activity";

/// The recorded server, as a collector finds it that watches all its databases.
pub(super) fn whole_server() -> CollectionSubject {
    let poll = DECLARED.iter().find(|read| read.id == INSTANCE_ACTIVITY).unwrap();
    Recorded::of(poll).remove(0).subject
}

pub(super) struct RecordedReads {
    reads: Vec<(Recorded, Asked)>,
    /// Which of them sends a statement. The first one answers for all.
    senders: BTreeMap<String, usize>,
    /// The same for what a read sends before its own statements: what the server is, and whether it has time for a read.
    proofs: BTreeMap<String, usize>,
}

impl RecordedReads {
    /// Those that the collector asks such a server by itself.
    pub(super) fn of(edition: i64, watched: &CollectionSubject) -> Self {
        let mut all = Self { reads: vec![], senders: BTreeMap::new(), proofs: BTreeMap::new() };
        let is_asked = |read: &&CaptureRead| read.purpose.serves(RecipePurpose::Baseline) && read.builtin_safety;
        for read in DECLARED.iter().filter(is_asked).filter(|read| read.subjects.iter().any(|one| one.accepts(watched)))
        {
            let is_it = |server: &Recorded| server.product.edition() == edition && server.subject == *watched;
            let Some(server) = Recorded::of(read).into_iter().find(is_it) else { continue };
            let (at, own) = (all.reads.len(), own_statements(read));
            let sent = read.sql.templates(&CollectionBudget::default()).unwrap();
            for sql in sent.iter().map(|sql| unmarked(sql)).filter(|sql| !own.contains(sql)) {
                all.proofs.entry(sql).or_insert(at);
            }
            if !SCRIPTED.contains(&read.id) {
                for sql in own {
                    all.senders.entry(sql).or_insert(at);
                }
            }
            all.reads.push((server, Asked::default()));
        }
        // A read can have the question for the server's identity among its own statements. The server may not call itself
        // something else there than in every other read.
        all.senders.retain(|sql, _| !all.proofs.contains_key(sql));
        all
    }

    /// `None` if it isn't a statement of such a read. A batch has as many results as `limits`.
    pub(super) fn answer(
        &mut self,
        sql: &str,
        parameters: &[SqlParameter],
        results: usize,
        now: DateTime<Utc>,
    ) -> Option<Vec<Vec<NativeRow>>> {
        let (recorded, asked) = &mut self.reads[*self.senders.get(&unmarked(sql))?];
        let answer = recorded.answer(asked, None, sql, parameters, &vec![usize::MAX; results]);
        let sets = answer.expect("the recorded login has every right").into_iter().map(healthy);
        // The window of a recording ended with its clock. The server's times have fewer digits than the clock of Linux.
        let ended =
            window(parameters).map_or(now, |(_, until)| until.duration_round_up(TimeDelta::microseconds(1)).unwrap());
        Some(sets.map(|rows| rows.iter().map(|row| moved(row, ended)).collect()).collect())
    }

    /// What the server says to a check that comes before the statements of a read.
    pub(super) fn proof(&mut self, sql: &str, parameters: &[SqlParameter]) -> Option<Vec<NativeRow>> {
        let (recorded, _) = &self.reads[*self.proofs.get(&unmarked(sql))?];
        let answer = recorded.answer(&mut Asked::default(), None, sql, parameters, &[usize::MAX]);
        Some(answer.expect("the recorded login has every right").remove(0))
    }
}

/// From when until when a history is asked for.
fn window(parameters: &[SqlParameter]) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let time = |parameter: &SqlParameter| match parameter {
        SqlParameter::Text(at) => at.parse().ok(),
        _ => None,
    };
    parameters.windows(2).find_map(|two| time(&two[0]).zip(time(&two[1])))
}

/// The recording is of one morning. Everything of that morning is as long ago as it was then.
pub(super) fn moved(row: &NativeRow, now: DateTime<Utc>) -> NativeRow {
    let recorded = RECORDED_AT.parse::<DateTime<Utc>>().unwrap();
    let day = recorded.format("%Y-%m-%dT0").to_string();
    let changed = row.columns().filter_map(|(name, value)| match value {
        Val::Text(at) if at.starts_with(&day) => Some((name, Val::Text(later(at, now - recorded)?))),
        _ => None,
    });
    replace(row, &changed.collect::<Vec<_>>())
}

/// In the same form: with a zone or without one, and with as many digits behind the seconds, or six if it has none.
fn later(at: &str, by: TimeDelta) -> Option<String> {
    let (at, zone) = at.strip_suffix('Z').map_or((at, ""), |at| (at, "Z"));
    let digits = at.split_once('.').map_or(6, |(_, fraction)| fraction.len());
    let moved = NaiveDateTime::parse_from_str(at, "%Y-%m-%dT%H:%M:%S%.f").ok()? + by;
    let fraction = moved.format("%f").to_string();
    Some(format!("{}.{}{zone}", moved.format("%Y-%m-%dT%H:%M:%S"), &fraction[..digits]))
}

pub(super) fn cell<'a>(row: &'a NativeRow, name: &str) -> Option<&'a Val> {
    row.columns().find(|(column, _)| *column == name).map(|(_, value)| value)
}

/// A recording has a value in every column, so it also shows troubles. Here nothing is wrong until a test says so.
fn healthy(rows: Vec<NativeRow>) -> Vec<NativeRow> {
    const QUEUE: &[(&str, Val)] = &[
        ("confirmed_count", Val::Int(0)),
        ("longest_wait_ms", Val::Null),
        ("unattributed_count", Val::Int(0)),
        ("unattributed_longest_wait_ms", Val::Null),
    ];
    const COPY: &[(&str, Val)] =
        &[("is_suspended", Val::Int(0)), ("suspend_reason", Val::Null), ("native_suspend_reason", Val::Null)];
    const SCHEDULER: &[(&str, Val)] = &[("work_queue_count", Val::Int(0))];
    const DAMAGED: &[(&str, Val)] = &[("pages", Val::Null), ("count", Val::Int(0)), ("last_native_at", Val::Null)];
    const TASK: &[(&str, Val)] = &[
        ("user_allocated_pages", Val::Int(0)),
        ("internal_allocated_pages", Val::Int(0)),
        ("internal_deallocated_pages", Val::Int(0)),
    ];
    let is_a_failure = |row: &NativeRow| cell(row, "oom_cause").is_some();
    let is_an_event = |row: &NativeRow| cell(row, "file_offset").is_some() && cell(row, "event_xml").is_some();
    let well = |row: NativeRow| {
        let own =
            [QUEUE, COPY, SCHEDULER, DAMAGED, TASK].into_iter().find(|columns| cell(&row, columns[0].0).is_some());
        own.map_or(row.clone(), |columns| replace(&row, columns))
    };
    rows.into_iter().filter(|row| !is_a_failure(row) && !is_an_event(row)).map(well).collect()
}

fn own_statements(read: &CaptureRead) -> Vec<String> {
    let statements = (read.sql.statements)(read.sql.admission, &CollectionBudget::default()).unwrap();
    statements.iter().map(|sql| unmarked(sql)).collect()
}

/// Without the mark that has the hash of its text, and with the database that a declaration has in its text.
fn unmarked(sql: &str) -> String {
    let mut parts = sql.split("/* culprit:template:");
    let beginning = parts.next().unwrap_or_default().to_owned();
    let text = parts.fold(beginning, |text, part| text + part.split_once(" */").map_or(part, |(_, rest)| rest));
    text.replace(&format!("database_id<>{RECORDED_DATABASE} THROW"), "database_id<>1 THROW")
}

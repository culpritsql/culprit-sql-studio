//! Reads of one Query Store interval that compete. The archive's reader and the views of each warehouse decide which
//! one counts, in Rust, SQL and KQL, so all of them are tested against these cases.
use super::window;
use culprit_core::telemetry::*;
use culprit_model::{CaptureIdentity, CaptureRevision, Counter};
use culprit_protocol::{CollectionTarget, PublishedResourceWindow};

/// The archived database that the cases belong to. Its incarnation is known, so its reads can replace each other.
pub const INCARNATION: &str = "window-original-epoch";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The executions of the one read that counts.
    Counts(u64),
    RowsMissing,
    Ambiguous,
    NotPublished,
    DatabaseNotIdentified,
}

pub struct IntervalRead {
    pub source: CollectionDescription,
    pub records: Vec<TelemetryRecord>,
    pub capture: CaptureIdentity,
    pub published: bool,
    pub loses_a_row: bool,
}

pub struct IntervalCase {
    pub name: &'static str,
    pub hour: u32,
    /// In the order in which they arrive.
    pub reads: Vec<IntervalRead>,
    pub verdict: Verdict,
}

fn read(hour: u32, position: (&str, u64, u64), executions: u64) -> IntervalRead {
    read_until(hour, hour + 1, position, executions)
}

/// The rows of a read add up to its number of executions, so a total tells which read it came from.
fn read_until(hour: u32, until: u32, position: (&str, u64, u64), executions: u64) -> IntervalRead {
    let (outbox, epoch, sequence) = position;
    let (source, mut records) = window::case_until(hour, until, Some(INCARNATION));
    let runtime = records.iter_mut().filter_map(|record| match record {
        TelemetryRecord::QueryRuntime(runtime) => Some(runtime),
        _ => None,
    });
    let mut counters = runtime.map(|runtime| &mut runtime.executions).collect::<Vec<_>>();
    let (first, rest) = counters.split_first_mut().unwrap();
    let rest = rest.iter().map(|counter| counter.get()).sum::<u64>();
    **first = Counter::new(executions - rest);
    let capture = CaptureIdentity {
        observation_id: format!("interval-read-{hour}-{outbox}-{epoch}-{sequence}"),
        revision: Some(CaptureRevision {
            outbox_id: outbox.into(),
            owner_epoch: epoch.to_string(),
            sequence: sequence.to_string(),
        }),
    };
    IntervalRead { source, records, capture, published: true, loses_a_row: false }
}

impl IntervalRead {
    fn unpublished(mut self) -> Self {
        self.published = false;
        self
    }
    fn losing_a_row(mut self) -> Self {
        self.loses_a_row = true;
        self
    }
}

/// The half day in which all cases start.
pub fn requested() -> PublishedResourceWindow {
    window::window(0, 12)
}

pub fn cases() -> Vec<IntervalCase> {
    use Verdict::*;
    let case = |name, hour, reads, verdict| IntervalCase { name, hour, reads, verdict };
    vec![
        case("one read", 0, vec![read(0, ("outbox", 1, 1), 50)], Counts(50)),
        // As text, 9 comes after 10.
        case("a second read", 1, vec![read(1, ("outbox", 1, 9), 60), read(1, ("outbox", 1, 10), 100)], Counts(100)),
        case(
            "an older read that arrives last",
            2,
            vec![read(2, ("outbox", 1, 12), 150), read(2, ("outbox", 1, 11), 140)],
            Counts(150),
        ),
        case(
            "a collector that started again and counts from the beginning",
            3,
            vec![read(3, ("outbox", 1, 40), 190), read(3, ("outbox", 2, 2), 200)],
            Counts(200),
        ),
        case(
            "reads from two queues",
            4,
            vec![read(4, ("outbox", 1, 41), 210), read(4, ("another-outbox", 1, 42), 220)],
            Ambiguous,
        ),
        case(
            "reads that disagree on the end of the interval",
            5,
            vec![read(5, ("outbox", 1, 43), 230), read_until(5, 7, ("outbox", 1, 44), 240)],
            Ambiguous,
        ),
        case(
            "two reads at one position",
            7,
            vec![read(7, ("outbox", 1, 45), 250), {
                let mut same = read(7, ("outbox", 1, 45), 260);
                same.capture.observation_id.push_str("-again");
                same
            }],
            Ambiguous,
        ),
        case(
            "a newest read that lost a row",
            8,
            vec![read(8, ("outbox", 1, 46), 270), read(8, ("outbox", 1, 47), 280).losing_a_row()],
            RowsMissing,
        ),
        case(
            "a newer read that isn't published yet",
            9,
            vec![read(9, ("outbox", 1, 48), 300), read(9, ("outbox", 1, 49), 310).unpublished()],
            Counts(300),
        ),
        case(
            "only a read that isn't published yet",
            10,
            vec![read(10, ("outbox", 1, 50), 320).unpublished()],
            NotPublished,
        ),
    ]
}

/// A database without a known incarnation. Under the same name it can be another one by the next read.
pub fn unidentified() -> IntervalCase {
    let reads = [(51, 330), (52, 340)].map(|(sequence, executions)| {
        let mut read = read(11, ("outbox", 1, sequence), executions);
        let CollectionTarget::Database(database) = &mut read.source.target else { unreachable!() };
        // A name of its own. Other captures of the plain fixture database share the warehouse with these cases.
        database.database = "unidentified".into();
        database.incarnation = None;
        window::rebind(&read.source, &mut read.records);
        read
    });
    IntervalCase {
        name: "a database that isn't identified",
        hour: 11,
        reads: reads.into(),
        verdict: Verdict::DatabaseNotIdentified,
    }
}

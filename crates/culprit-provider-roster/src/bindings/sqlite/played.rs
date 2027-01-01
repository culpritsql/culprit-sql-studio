//! Reads the example file of each declared read, opened as the host opens it, and checks what every read has to keep. So a
//! new read needs no test here.
use super::tests::{Fixture, generous_metadata_budget};
use crate::played::{Captured, answered, keeps_its_promises, sources};
use culprit_core::{facts::EngineFact, telemetry::*};
use culprit_model::{Result, SourceState};
use culprit_protocol::{
    CollectionSubject,
    declared_reads::test_support::{Decisions, Promises},
};
use culprit_sqlite_knowledge::reads::{READS, Read};

async fn capture(file: &Fixture, request: &CollectionRequest) -> Result<Captured> {
    crate::played::capture(file.source(request), request).await
}

/// Everything that is wrong with the read.
async fn play(read: &'static Read, decisions: &mut Decisions) -> Vec<String> {
    let example = read.dataset.example();
    let (mut promises, mut wrong) = (Promises::default(), Vec::new());
    let mut check = |holds: bool, what: &str| {
        if !holds {
            wrong.push(format!("{}: {what}", read.id));
        }
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(read.dataset.recorded()),
        budget: generous_metadata_budget(),
    };
    let file = Fixture::with(example);
    let captured = match self::capture(&file, &request).await {
        Ok(captured) => captured,
        Err(error) => {
            promises.capture::<TelemetryRecord>(read.id, Err(&error), read.max_rows);
            return promises.finish(read.id);
        }
    };
    let standby = file.that_nobody_may_write(async || self::capture(&file, &request).await).await;
    let copy = standby.map(|captured| answered(&captured));
    promises.on_standby(read.id, read.on_standby, Ok(&answered(&captured)), copy.as_ref());
    let sources = sources(&captured.0);
    let has_source = sources.len() == 1 && sources[0].source == read.source;
    check(has_source, "its capture has another source");
    check(sources[0].state == SourceState::Collected, "its example has no such source");
    decisions.played(read.id, read.dataset.saves(), example, vec![serde_json::to_value(&captured).unwrap()]);
    keeps_its_promises(&mut promises, read.id, &captured, (&[read.source], read.max_rows), |fact| match fact {
        EngineFact::Sqlite(fact) => Some(fact),
        _ => None,
    });
    wrong.extend(promises.finish(read.id));
    wrong
}

#[tokio::test]
async fn the_rows_of_a_declared_read_keep_their_promises() {
    let (mut wrong, mut decisions) = (Vec::new(), Decisions::default());
    for read in READS {
        wrong.extend(play(read, &mut decisions).await);
    }
    wrong.extend(decisions.broken(READS.iter().map(|read| read.id)));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

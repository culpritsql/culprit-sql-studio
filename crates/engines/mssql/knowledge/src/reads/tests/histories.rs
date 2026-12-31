//! Plays the reads of what a server recorded about itself: its load and its deadlocks. They come in pages, and each copy of a
//! database recorded something else.
use super::{own::as_another, *};
use crate::{
    capture_recipes::Reader,
    deadlock_history::reads::capture::{EventRead, EventRequest},
    resources::reads::history::capture::{
        DatabaseScope, PoolScope, ResourceHistorySelection, ResourceReader, ResourceScope,
    },
    row::Val,
    test_support::{
        played::{Says, Session, opening_of},
        recorded::{HOST, OnlyRead, PORT, Recorded},
    },
};
use culprit_model::Result;
use culprit_protocol::{CollectionReadFields, CollectionStop, CollectionSubject, TelemetryStream};

/// Every recorded server has the same time, and the last minute before it.
const MINUTE: [&str; 2] = ["2020-01-01T05:59:00Z", "2020-01-01T06:00:00Z"];

/// A history that was read to its end.
struct Ended {
    records: usize,
    /// How many statements it took, before the server had to prove itself again.
    statements: usize,
    /// Whether the last look asked for what the test changed.
    said: bool,
    unchanged: bool,
}

async fn load(read: &CaptureRead, server: &Recorded, says: Vec<Says>) -> Result<Ended> {
    let bounds = MINUTE.map(|at| at.parse().unwrap());
    let budget = opening_of(read.limit, server).budget;
    let selection = ResourceHistorySelection::new(server.subject.clone(), bounds.into(), budget)?;
    let io = Session::saying(server, says);
    match server.subject {
        CollectionSubject::Database => {
            to_its_end(ResourceReader::new(io, selection, DatabaseScope::new(HOST.into(), PORT))).await
        }
        _ => to_its_end(ResourceReader::new(io, selection, PoolScope)).await,
    }
}

async fn to_its_end<S: ResourceScope>(mut reader: ResourceReader<Session<'_>, S>) -> Result<Ended> {
    reader.observe().await?;
    let (mut records, mut cursor) = (0, None);
    loop {
        match reader.read_page(TelemetryStream::ResourceSamples, cursor.as_deref()).await? {
            CollectionReadFields::Page { records: page, next_cursor } => {
                records += page.len();
                cursor = next_cursor;
            }
            CollectionReadFields::Stopped(stop) => return Err(stop.error()),
        }
        if cursor.is_none() {
            break;
        }
    }
    let statements = reader.session().sent();
    let unchanged = reader.recheck().await?;
    Ok(Ended { records, statements, said: reader.session().said, unchanged })
}

async fn deadlocks(read: &CaptureRead, server: &Recorded, says: Vec<Says>) -> Result<Ended> {
    let [from, until] = MINUTE;
    let budget = opening_of(read.limit, server).budget;
    let request = EventRequest::new(&server.subject, from, until, None, budget)?;
    let mut reader = EventRead::new(Session::saying(server, says), request, HOST.into(), PORT, None, |_| Ok(100));
    reader.observe().await?;
    let CollectionReadFields::Page { records, next_cursor: None } =
        reader.read_page(TelemetryStream::DeadlockEvents, None).await?
    else {
        panic!("the recorded deadlocks fit in one page")
    };
    let statements = reader.session().sent();
    let unchanged = reader.recheck().await?;
    Ok(Ended { records: records.len(), statements, said: reader.session().said, unchanged })
}

async fn comes_from_one_server(
    read: &CaptureRead,
    server: &Recorded,
    ask: impl AsyncFn(&CaptureRead, &Recorded, Vec<Says>) -> Result<Ended>,
) {
    let on = format!("{} on {:?}", read.id, server.product);
    let taken = ask(read, server, vec![]).await.unwrap_or_else(|error| panic!("{on}: {error:?}"));
    assert!(taken.records > 0 && taken.unchanged, "{on}: {} records, {}", taken.records, taken.unchanged);

    let (column, value) = as_another(server.product.edition());
    let from_another = vec![Says(taken.statements..usize::MAX, column, value)];
    match ask(read, server, from_another).await {
        Ok(ended) => assert!(ended.said && !ended.unchanged, "{on} ends on another server"),
        Err(error) => assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{on}"),
    }
}

#[tokio::test]
async fn a_history_counts_only_if_its_server_is_still_there_after_the_last_page() {
    let mut played = [0, 0];
    for read in RECIPES {
        for server in &Recorded::of(read) {
            match read.reader() {
                Reader::ResourceHistory => comes_from_one_server(read, server, load).await,
                Reader::Deadlocks => comes_from_one_server(read, server, deadlocks).await,
                _ => continue,
            }
            played[usize::from(matches!(read.reader(), Reader::Deadlocks))] += 1;
        }
    }
    assert!(played.iter().all(|servers| *servers > 1), "{played:?}");
}

/// After a failover the new primary has the samples of its time as a copy. They aren't the load of the primary.
#[tokio::test]
async fn the_load_of_a_server_is_recorded_under_the_role_that_it_had() {
    let mut played = 0;
    for read in RECIPES.iter().filter(|read| matches!(read.reader(), Reader::ResourceHistory)) {
        let is_primary =
            |server: &&Recorded| server.subject == CollectionSubject::Database && !server.said("READ_ONLY");
        for server in Recorded::of(read).iter().filter(is_primary) {
            let had = |role| vec![Says(0..usize::MAX, "replica_role", role)];
            let copy = server.read_only(OnlyRead::IsACopy);
            for (server, right, wrong) in [(server, 0, 1), (&copy, 1, 77)] {
                let on = format!("{:?} with the role {right}", server.product);
                assert!(load(read, server, had(Val::Int(right))).await.unwrap().unchanged, "{on}");
                assert!(load(read, server, had(Val::Int(wrong))).await.is_err(), "{on}");
                assert!(load(read, server, had(Val::Null)).await.is_err(), "{on}");
                played += 1;
            }
        }
    }
    assert!(played > 0);
}

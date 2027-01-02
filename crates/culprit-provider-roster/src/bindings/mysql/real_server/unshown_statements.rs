//! Somebody runs a statement with the bytes of an image. While it runs, MySQL 9.7 refuses its list of the sessions, and with a
//! transaction open also the list of those. An incident has to name who waits and who has the row all the same. On every
//! other server the same test shows what it names with the lists.
use super::*;
use culprit_model::{coverage::UnreadAnswer, plan::ClientName, time::parse_utc_instant};

/// The beginning of an image. None of these bytes begins a letter.
const IMAGE: &[u8] = b"\xff\xd8\xff\xe0JFIF";
/// How an answer would show it.
const SHOWN: &str = "JFIF";
const REFUSED: u16 = 3854;
/// So much can lie between the two moments at which a poll reads the clock and the server makes its list. MySQL's status
/// text has whole seconds.
const ABOUT_THE_SAME_MS: u64 = 1_500;

/// Whose statement has the image.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Shows {
    Waiter,
    /// It has the row and runs something else.
    Blocker,
    SomebodyElse,
}

pub(super) async fn is_refused(control: &mut Conn) -> bool {
    match control.query_drop("SELECT ID FROM information_schema.PROCESSLIST").await {
        Ok(()) => false,
        Err(support::NativeError::Server(error)) if error.code == REFUSED => true,
        Err(error) => panic!("{error}"),
    }
}

/// Somebody who is connected to the database of the poll under this name.
pub(super) async fn client(control: &Conn, application: &str) -> Conn {
    // The driver names its application only without encryption.
    let options = support::OptsBuilder::from_opts(control.opts().clone())
        .ssl_opts(None)
        .db_name(Some("culprit_smoke"))
        .connect_attribute("program_name", application);
    Conn::new(options).await.unwrap()
}

/// Waits without the server's own list until this session is at work.
pub(super) async fn until_at_work(control: &mut Conn, session: u32) {
    let sql = "SELECT COUNT(*) FROM performance_schema.threads
        WHERE PROCESSLIST_ID=? AND PROCESSLIST_COMMAND IN ('Query','Execute')";
    for _ in 0..600 {
        if control.exec_first::<u32, _, _>(sql, (session,)).await.unwrap() == Some(1) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("session {session} doesn't work after a minute");
}

/// Runs until somebody ends it.
pub(super) async fn write_an_image(mut session: Conn) {
    let _ = session.query_drop([b"SELECT SLEEP(600), _binary'".as_slice(), IMAGE, b"'"].concat()).await;
}

/// How often somebody has asked the server for its status text.
async fn status_texts(control: &mut Conn) -> u64 {
    let counter: Option<(String, u64)> =
        control.query_first("SHOW GLOBAL STATUS LIKE 'Com_show_engine_status'").await.unwrap();
    counter.unwrap().1
}

fn listed(capture: &Captured, session: u32) -> Option<&ActivityObservation> {
    capture.records.iter().find_map(|record| match &record.record {
        TelemetryRecord::Activity(row) if row.key.session.id == session.to_string() => Some(row.as_ref()),
        _ => None,
    })
}

fn row(capture: &Captured, session: u32) -> &ActivityObservation {
    listed(capture, session).unwrap_or_else(|| panic!("session {session} is missing"))
}

fn names_of(row: &ActivityObservation) -> [Option<&str>; 3] {
    let client = row.client.as_ref();
    let name = |name: fn(&culprit_model::plan::ActivityClient) -> &Option<ClientName>| {
        client.and_then(|client| name(client).as_deref())
    };
    [name(|client| &client.user), name(|client| &client.application), name(|client| &client.host)]
}

fn waited(row: &ActivityObservation) -> u64 {
    row.wait.as_ref().unwrap().elapsed_ms.expect("the server says since when").get()
}

fn age(row: &ActivityObservation) -> u64 {
    row.transaction_age_ms.expect("the server says since when").get()
}

fn unread(capture: &Captured) -> Option<UnreadAnswer> {
    capture.source().unwrap().observation.activity().unwrap().coverage.unread_transactions.clone()
}

#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture"]
async fn an_incident_names_who_waits_and_who_has_the_row_while_an_image_is_written() {
    for shows in [Shows::Waiter, Shows::Blocker, Shows::SomebodyElse] {
        names_both(shows).await;
    }
}

async fn names_both(shows: Shows) {
    let fixture = OwnedServer::open();
    let mut control = fixture.control().await;
    let version: String = control.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let case = format!("{version}, {shows:?}");
    let refuses = Flavor::of_version(&version) == Flavor::Mysql && culprit_model::version_at_least(&version, [9, 0, 0]);
    make_the_table(&mut control).await;
    control.query_drop("ALTER TABLE culprit_queues ADD picture BLOB").await.unwrap();

    let mut running = JoinSet::new();
    let mut everybody = Vec::new();
    let mut holder = client(&control, "stock").await;
    for sql in ["START TRANSACTION", "UPDATE culprit_queues SET n=n+100 WHERE id=1"] {
        holder.query_drop(sql).await.unwrap();
    }
    let has_the_row = holder.id();
    if shows == Shows::Blocker {
        // Prepared, as an application sends an image.
        running.spawn(async move {
            let _ = holder.exec_drop("SELECT SLEEP(600), ?", (IMAGE,)).await;
        });
        until_at_work(&mut control, has_the_row).await;
    } else {
        everybody.push(holder);
    }

    let mut waiter = client(&control, "shop").await;
    waiter.query_drop("SET SESSION innodb_lock_wait_timeout=600").await.unwrap();
    let waits = waiter.id();
    let picture = if shows == Shows::Waiter { IMAGE } else { b"none" };
    let change = [b"UPDATE culprit_queues SET n=n+1, picture=_binary'".as_slice(), picture, b"' WHERE id=1"].concat();
    running.spawn(async move {
        let _ = waiter.query_drop(change).await;
    });
    until_at_work(&mut control, waits).await;

    // InnoDB has a transaction only from its first table on. So one that only began is in none of the two lists, and it's no
    // loss that the poll leaves it out without them too.
    let mut only_began = client(&control, "pool").await;
    only_began.query_drop("START TRANSACTION").await.unwrap();
    let began = only_began.id();
    everybody.push(only_began);
    let mut image = None;
    if shows == Shows::SomebodyElse {
        let writes = client(&control, "pictures").await;
        image = Some(writes.id());
        running.spawn(write_an_image(writes));
        until_at_work(&mut control, image.unwrap()).await;
    }
    tokio::time::sleep(WORTH_AN_INCIDENT).await;

    // One provider for all polls, as the collector has it.
    let (reader, mut captures) = (fixture.reader(), OwnedCaptures::new().unwrap());
    assert_eq!(is_refused(&mut control).await, refuses, "{case}");
    let polled = reader.capture(&mut captures, "an-image", poll()).await;
    let update = incidents(&polled, None);
    assert_eq!(update.checkpoint.episodes.len(), 1, "{case}: it needs no second poll");
    assert_eq!(blamed(&update.checkpoint), BTreeSet::from([has_the_row.to_string()]), "{case}");
    assert_eq!(waits_for(&polled, &waits.to_string()), BTreeSet::from([has_the_row.to_string()]), "{case}");
    assert_eq!(update.focuses.len(), 1, "{case}");
    for (_, focus) in update.focuses {
        let answer = reader.capture(&mut captures, "an-image", who_blocks_whom(focus)).await;
        assert_eq!(waits_for(&answer, &waits.to_string()), BTreeSet::from([has_the_row.to_string()]), "{case}");
        for (session, application) in [(waits, "shop"), (has_the_row, "stock")] {
            let [login, program, host] = names_of(row(&answer, session));
            assert_eq!((login, program), (Some(&*login_of(&fixture)), Some(application)), "{case}");
            assert!(host.is_some_and(|host| !host.is_empty()), "{case}: {application}");
        }
        assert!(waited(row(&answer, waits)) >= WaitLimit::WAIT.lasts_ms, "{case}");
        assert!(!format!("{:?}", answer.records.iter().map(|one| &one.record).collect::<Vec<_>>()).contains(SHOWN));
    }
    assert!(!format!("{:?}", polled.records.iter().map(|one| &one.record).collect::<Vec<_>>()).contains(SHOWN));
    let provider = crate::mysql::real_server::provider(&fixture.specification).unwrap();
    let live = provider.live().await.unwrap();
    let session = live.sessions.iter().find(|session| session.id == waits.to_string()).expect("the waiter is listed");
    assert_eq!(session.blocked_by, Some(has_the_row.to_string()), "{case}");
    let pairs = provider.lock_waits().await.unwrap().waits;
    assert!(!pairs.is_empty() && !format!("{live:?} {pairs:?}").contains(SHOWN), "{case}");
    assert_eq!(is_refused(&mut control).await, refuses, "{case}: all of this was without the lists");

    if let Some(image) = image {
        let mut reads = client(&control, "report").await;
        for sql in ["START TRANSACTION", "SELECT COUNT(*) FROM culprit_queues"] {
            reads.query_drop(sql).await.unwrap();
        }
        let only_reads = reads.id();
        everybody.push(reads);
        tokio::time::sleep(NEXT_POLL).await;
        let without = reader.capture(&mut captures, "an-image", poll()).await;
        assert_eq!(is_refused(&mut control).await, refuses, "{case}");
        // The status text has no transaction that only reads, so its number is missing. The poll says whose statement is the
        // reason.
        let named = unread(&without).map(|unread| match unread {
            UnreadAnswer::Refused(refusal) => refusal.labels().1,
            unread => panic!("{case}: {unread:?}"),
        });
        assert_eq!(named, refuses.then(|| image.to_string()), "{case}");

        // The statement ends, and the next poll of the same collector has everything again, by the lists alone.
        control.query_drop(format!("KILL {image}")).await.unwrap();
        while is_refused(&mut control).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(NEXT_POLL).await;
        let texts = status_texts(&mut control).await;
        let with = reader.capture(&mut captures, "an-image", poll()).await;
        assert_eq!(unread(&with), None, "{case}");
        if refuses {
            assert_eq!(status_texts(&mut control).await, texts, "{case}: nobody asked for the status text");
        }
        let (first, second) =
            (incidents(&without, None).checkpoint, incidents(&with, Some(&update.checkpoint)).checkpoint);
        assert_eq!((blamed(&first), first.episodes.len()), (blamed(&second), second.episodes.len()), "{case}");
        assert_eq!(second.episodes[0].id, update.checkpoint.episodes[0].id, "{case}: the same incident goes on");

        // Both say the same about everybody, as far as the clock has gone on between them.
        let at = |capture: &Captured| {
            parse_utc_instant(&capture.source().unwrap().observation.activity().unwrap().at).unwrap()
        };
        let between = u64::try_from((at(&with) - at(&without)).num_milliseconds()).unwrap();
        for session in [has_the_row, waits, only_reads] {
            let (before, after) = (row(&without, session), row(&with, session));
            let gone = age(after).abs_diff(age(before) + between);
            assert!(gone <= ABOUT_THE_SAME_MS, "{case}, {session}: {before:?} and {after:?}");
            assert_eq!(before.open_transactions, after.open_transactions, "{case}, {session}");
        }
        let (before, after) = (row(&without, waits), row(&with, waits));
        assert!(waited(after).abs_diff(waited(before) + between) <= ABOUT_THE_SAME_MS, "{case}: {before:?}, {after:?}");
        let number = |capture: &Captured| row(capture, has_the_row).key.transaction.clone();
        assert!(number(&with).is_some() && number(&with) == number(&without), "{case}");
        for capture in [&without, &with] {
            let began = listed(capture, began).and_then(|row| row.open_transactions);
            assert_eq!(began, None, "{case}: it only began");
        }
    }

    for session in [waits, has_the_row] {
        let _ = control.query_drop(format!("KILL {session}")).await;
    }
    running.join_all().await;
    drop(everybody);
    until_gone(&mut control, &[waits, has_the_row, began]).await;
    control.query_drop("DROP TABLE culprit_queues").await.unwrap();
    control.disconnect().await.unwrap();
}

/// The next test finds nobody of this one.
async fn until_gone(control: &mut Conn, sessions: &[u32]) {
    let ids = sessions.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let sql = format!("SELECT COUNT(*) FROM performance_schema.threads WHERE PROCESSLIST_ID IN ({ids})");
    for _ in 0..600 {
        if control.query_first::<u32, _>(&sql).await.unwrap() == Some(0) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the sessions of this test are still there after a minute");
}

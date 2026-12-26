//! Sessions that wait for the lock of another one.
use super::*;

/// Six sessions that one poll saw and nobody finds again, so nobody can prove any more which statement took the lock. The
/// one at the head runs something else than the five that wait. The answer names its session, shows the update that waited,
/// and says that this one waited. The hour that closes later says how much of all waits for locks that update had.
#[tokio::test(start_paused = true)]
async fn a_chain_that_is_gone_before_anybody_asks_is_one_case_with_its_head_and_the_share_of_the_update_that_waited() {
    const HEADLINE: &str = "Session 71 kept 5 requests waiting. The longest had waited 4.0 s.";
    let [_, _, empties_carts, _] = SMALLER_ONES;
    let mut server = Server::new(SHOP, vec![]);
    let members = vec![
        runs(71, empties_carts),
        waits_for(72, 71, CLOSES_DAYS),
        waits_for(73, 72, CLOSES_DAYS),
        waits_for(74, 73, CLOSES_DAYS),
        waits_for(75, 73, CLOSES_DAYS),
        waits_for(76, 73, CLOSES_DAYS),
    ];
    server.chains = vec![Chain { seen_by: 1, members, holder: Holder::Gone, object: "dbo.stock_days" }];
    let hour = vec![ran(CLOSES_DAYS.id, 1_014, 9_000, 4_849), ran(empties_carts.id, 100, 9_000, 106)];
    server.hours = Some(history(3, &[CLOSES_DAYS, empties_carts], vec![hour]).await);
    let collector = collected(server, UNTIL_THE_HOUR_IS_READ).await;

    let pages = collector.told_about(SHOP, 2).await;
    let (answer, case) = only_incident(&pages);
    assert_eq!(
        answer.case_id,
        answers(&pages)[0].case_id,
        "the wait comes before what the hour says:\n{}",
        list(&pages)
    );
    assert_eq!((answer.headline.as_deref(), answer.status), (Some(HEADLINE), DerivedAttributionStatus::ActorOnly));
    assert_eq!(role(answer), Some(AnsweredStatementKind::Suffered), "{answer:#?}");
    assert!(sql(answer).unwrap().starts_with("UPDATE dbo.stock_days SET closed = "), "{answer:#?}");
    let shares = case.case.impact.shares.iter().map(|share| (share.own, share.whole)).collect::<Vec<_>>();
    assert_eq!(shares, [(4_849.0, 4_955.0)]);

    let sessions = |role| case.with(role).into_iter().map(|one| one.id()).collect::<Vec<_>>();
    assert_eq!(sessions(Role::HeadBlocker), ["71"]);
    // Who waits in the middle holds up others and is held up too.
    assert_eq!(sessions(Role::IntermediateBlocker), ["72", "73"]);
    assert_eq!(sessions(Role::Affected), ["72", "73", "74", "75", "76"]);
    let on = Some("dbo.stock_days");
    let mut chain = waited(case);
    chain.sort_unstable();
    let behind = [("72", "71"), ("73", "72"), ("74", "73"), ("75", "73"), ("76", "73")];
    assert_eq!(chain, behind.map(|(waiter, blocker)| (waiter, blocker, on, Some(4_000))));
    assert!(case.blames_no_statement(), "{case:#?}");
    // What the head ran at that moment stands with its session, and nothing more is said of it.
    let [ran] = case.session("71").statements.as_slice() else { panic!("{:#?}", case.session("71")) };
    let DerivedParticipantStatement::Current { statement } = ran else { panic!("{ran:#?}") };
    assert!(statement.sql.whole_text().unwrap().starts_with("DELETE FROM dbo.carts"), "{statement:#?}");
    let printed = printed(&pages);
    for said in [HEADLINE, "DELETE FROM dbo.carts", "(4.8 s of 5.0 s)"] {
        assert!(printed.contains(said), "it doesn't say {said:?}:\n{printed}");
    }
    assert!(!format!("{pages:?}").contains("= 17"), "a value of a customer's statement");
}

/// The transaction shows whether the statement at the head can have taken the lock. If it can't, the answer names the
/// session, shows the statement that waited, and says that this one waited.
#[tokio::test(start_paused = true)]
async fn only_the_statement_that_took_the_lock_is_called_responsible() {
    for holder in [Holder::OneStatement, Holder::OpenTransaction, Holder::WentOn, Holder::Gone] {
        let mut server = Server::new(SHOP, vec![]);
        let members = vec![runs(71, CLOSES_DAYS), waits_for(72, 71, COUNTS_STOCK)];
        server.chains = vec![Chain { seen_by: 1, members, holder, object: "dbo.stock_days" }];
        server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], vec![]).await);
        let collector = collected(server, 300).await;

        let case = incident(&collector, "Lock-wait").await;
        let is_proven = holder == Holder::OneStatement;
        assert_eq!(read_with_the_proof(&case).is_some(), is_proven, "{holder:?}: {case:?}");
        let expected = if is_proven { Shown::RESPONSIBLE } else { Shown::NOT_KNOWN };
        expected.is_what_a_person_reads(&collector.told_about(SHOP, 1).await, &format!("{holder:?}"));
    }
}

/// A script has played each of these on a real server, so it's known which statement took the lock. The server's answer
/// about session 71 is recorded: its transaction, its locks, how it runs, and the lock that session 72 waits for. That
/// there are two such sessions, how long they have been there, the texts of their statements and the name of the table are
/// made up.
async fn played(cases: &[(&'static str, Played, Member)]) -> Collector {
    let first_ends = shard::minutes_before_an_hour_ends(3).await;
    let server = |(database, played, head): &(&'static str, Played, Member)| {
        let mut server = Server::new(database, vec![]);
        let is_own = played.on != PlayedOn::Azure;
        server.edition = if is_own { ENTERPRISE } else { AZURE };
        let (members, holder) = (vec![*head, waits_for(72, 71, COUNTS_STOCK)], Holder::Played(*played));
        server.chains = vec![Chain { seen_by: 1, members, holder, object: "dbo.stock_days" }];
        let hours = from_hour(first_ends, &[CLOSES_DAYS, COUNTS_STOCK], vec![]);
        server.hours = Some(RecordedHours { on_own_server: is_own, ..hours });
        (server, *database)
    };
    let collector = Collector::with(cases.iter().map(server).collect(), None).await;
    works(&collector, 300).await;
    collector
}

/// Alone, in a string with parameters or in a procedure, the statement is a transaction of its own.
#[tokio::test(start_paused = true)]
async fn a_statement_that_took_the_lock_on_a_real_server_is_called_responsible() {
    let update = runs(71, CLOSES_DAYS);
    let in_procedure = Member { sent: Sent::InProcedure, ..update };
    let cases = [
        ("azure-batch", Played { case: "1a", on: PlayedOn::Azure }, update),
        ("azure-parameters", Played { case: "1b", on: PlayedOn::Azure }, update),
        ("azure-procedure", Played { case: "1c", on: PlayedOn::Azure }, in_procedure),
        ("own-batch", Played { case: "1a", on: PlayedOn::OwnServer }, update),
        ("own-optimized-batch", Played { case: "1a", on: PlayedOn::OptimizedLocking }, update),
        ("own-optimized-procedure", Played { case: "1c", on: PlayedOn::OptimizedLocking }, in_procedure),
    ];
    let collector = played(&cases).await;
    for (database, _, head) in cases {
        let pages = collector.told_about(database, 1).await;
        Shown::RESPONSIBLE.is_what_a_person_reads(&pages, database);
        assert_eq!(printed(&pages).contains(PROCEDURE), head.sent == Sent::InProcedure, "{database}");
    }
}

/// Another statement took the lock, and session 71 runs something else by now or nothing at all. In each of these the
/// text that Culprit finds there is the wrong one.
#[tokio::test(start_paused = true)]
async fn a_statement_that_did_not_take_the_lock_on_a_real_server_is_never_blamed() {
    let update = runs(71, CLOSES_DAYS);
    let another = Member { hash: Some("00000000000000E1"), sql: "UPDATE dbo.stock_days SET note = 17", ..update };
    let in_trigger = Member { hash: Some("00000000000000E2"), sql: "UPDATE dbo.stock_log SET day = 17", ..update };
    let pauses = Member { hash: None, sql: "WAITFOR DELAY '00:00:17'", ..update };
    let idle = Member { state: State::Sleeps, hash: None, ..update };
    let has_read = Member { sql: "SELECT name FROM dbo.customers WHERE id = 17", ..idle };
    let cases = [
        ("azure-trigger", Played { case: "1n", on: PlayedOn::Azure }, in_trigger),
        ("azure-transaction", Played { case: "8q", on: PlayedOn::Azure }, update),
        ("azure-other-rows", Played { case: "8r", on: PlayedOn::Azure }, update),
        ("own-other-update", Played { case: "8s", on: PlayedOn::OwnServer }, another),
        ("own-pause", Played { case: "2j", on: PlayedOn::OwnServer }, pauses),
        ("own-idle", Played { case: "8b", on: PlayedOn::OwnServer }, idle),
        ("own-idle-after-a-read", Played { case: "8d", on: PlayedOn::OwnServer }, has_read),
    ];
    let collector = played(&cases).await;
    for (database, ..) in cases {
        Shown::NOT_KNOWN.is_what_a_person_reads(&collector.told_about(database, 1).await, database);
    }
}

/// The transaction of an idle session began in its last batch, and nothing says which statement in it took the lock.
#[tokio::test(start_paused = true)]
async fn the_last_batch_that_took_the_lock_on_a_real_server_is_suspected_as_a_whole() {
    let idle = Member { state: State::Sleeps, hash: None, ..runs(71, CLOSES_DAYS) };
    let collector = played(&[(SHOP, Played { case: "8w", on: PlayedOn::OwnServer }, idle)]).await;
    Shown::IN_THE_LAST_BATCH.is_what_a_person_reads(&collector.told_about(SHOP, 1).await, "8w");
}

/// The follow-up in which the server said that this statement took the lock. No row of a poll shows it.
fn read_with_the_proof(incident: &Row) -> Option<String> {
    let participants = parsed(incident, "Participants");
    let statements = participants.as_array().unwrap().iter().flat_map(|one| one["statements"].as_array().unwrap());
    let proven = statements.filter(|known| known["kind"] == "responsible").collect::<Vec<_>>();
    let relations = proven.first()?["statement"]["relations"].as_array().unwrap();
    let read = relations[0]["said_in"]["capture"]["observation_id"].as_str().expect("a proof without its read");
    let polls = participants.as_array().unwrap().iter().flat_map(|one| one["sightings"].as_array().unwrap());
    for poll in polls {
        assert_ne!(poll["evidence"]["capture"]["observation_id"], read, "a poll doesn't show who took a lock");
    }
    Some(read.to_owned())
}

/// Our login may not see every session. Then the one that has the lock is known only by its number, and it still isn't
/// the fault of whoever waits for it.
#[tokio::test(start_paused = true)]
async fn a_blocker_that_we_may_not_see_keeps_its_number_and_nobody_who_waits_is_blamed() {
    let mut server = Server::new(SHOP, vec![]);
    let members = vec![waits_for(72, 99, CLOSES_DAYS), waits_for(73, 72, COUNTS_STOCK)];
    server.chains = vec![Chain { seen_by: 1, members, holder: Holder::OpenTransaction, object: "dbo.stock_days" }];
    server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], vec![]).await);
    let collector = collected(server, 300).await;

    let pages = collector.told_about(SHOP, 1).await;
    let case = names_only_the_number_of_session_99(&pages, 2);
    let on = Some("dbo.stock_days");
    assert_eq!(waited(case), [("72", "99", on, Some(4_000)), ("73", "72", on, Some(4_000))]);
    let printed = printed(&pages);
    let whys = [
        "The collector's login found no session 99, so it isn't known whether it was itself waiting.",
        "this login isn't allowed to see it. The session may also belong to another database.",
        "only to a login with VIEW SERVER STATE",
    ];
    for why in whys {
        assert!(printed.contains(why), "{why}: {printed}");
    }
}

/// Applications seldom send a statement alone. In a procedure or with parameters it is the same statement, and the answer
/// says where it stands.
#[tokio::test(start_paused = true)]
async fn a_statement_in_a_procedure_or_with_parameters_is_called_responsible_too() {
    for sent in [Sent::InProcedure, Sent::WithParameters] {
        let mut server = Server::new(SHOP, vec![]);
        let members = vec![Member { sent, ..runs(71, CLOSES_DAYS) }, waits_for(72, 71, COUNTS_STOCK)];
        server.chains = vec![Chain { seen_by: 1, members, holder: Holder::OneStatement, object: "dbo.stock_days" }];
        server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], vec![]).await);
        let collector = collected(server, 300).await;

        let case = incident(&collector, "Lock-wait").await;
        assert_eq!(string(&case, "AttributionStatus"), "statement-confirmed", "{sent:?}: {case:?}");
        assert_eq!(string(&case, "Participants").contains(PROCEDURE), sent == Sent::InProcedure, "{case:?}");
        let pages = collector.told_about(SHOP, 1).await;
        let [answer] = answers(&pages)[..] else { panic!("one wait, one case") };
        assert_eq!(role(answer), Some(AnsweredStatementKind::Responsible), "{sent:?}: {answer:?}");
        assert!(sql(answer).unwrap().contains("UPDATE dbo.stock_days"), "{sent:?}: {answer:?}");
    }
}

/// The poll saw the blocker, and it still runs when the collector asks who it is.
#[tokio::test(start_paused = true)]
async fn a_blocker_that_still_runs_shows_its_statement_and_the_procedure_around_it() {
    let mut server = Server::new(SHOP, vec![]);
    let members = vec![Member { sent: Sent::InProcedure, ..runs(71, CLOSES_DAYS) }, waits_for(72, 71, COUNTS_STOCK)];
    server.chains = vec![Chain { seen_by: 1, members, holder: Holder::OpenTransaction, object: "dbo.stock_days" }];
    server.chains_last = true;
    server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], vec![]).await);
    let collector = collected(server, 300).await;

    let case = incident(&collector, "Lock-wait").await;
    let participants = parsed(&case, "Participants");
    let blocker = participants.as_array().unwrap().iter().find(|one| one["id"] == "71").unwrap();
    let [known] = blocker["statements"].as_array().unwrap().as_slice() else { panic!("{blocker}") };
    let known = known["statement"].get("statement").unwrap_or(&known["statement"]);
    assert!(known["sql"]["text"].as_str().unwrap().contains("UPDATE dbo.stock_days"), "{known}");
    assert_eq!(known["code"]["content"]["name"], PROCEDURE, "{known}");
    assert_eq!(known["code"]["phase"], "running", "the statement is known, so nothing says why it isn't");
}

/// An idle session still has its lock. The server keeps its last batch, but that one can have come long after the lock.
/// Then nobody suspects it, and the answer shows the statement that waited. The batch still stands with its session.
#[tokio::test(start_paused = true)]
async fn the_last_batch_of_an_idle_session_is_only_suspected_and_only_if_its_transaction_began_in_it() {
    for (holder, expected) in
        [(Holder::LastBatch, Shown::IN_THE_LAST_BATCH), (Holder::OpenTransaction, Shown::NOT_KNOWN)]
    {
        let mut server = Server::new(SHOP, vec![]);
        let idle = Member { state: State::Sleeps, hash: None, ..runs(71, CLOSES_DAYS) };
        let members = vec![idle, waits_for(72, 71, COUNTS_STOCK)];
        server.chains = vec![Chain { seen_by: 1, members, holder, object: "dbo.stock_days" }];
        server.hours = Some(history(3, &[COUNTS_STOCK], vec![]).await);
        let collector = collected(server, 300).await;

        let pages = collector.told_about(SHOP, 1).await;
        expected.is_what_a_person_reads(&pages, &format!("{holder:?}"));
        // The archive says the same in its own columns, for whoever asks it directly.
        let case = incident(&collector, "Lock-wait").await;
        assert_eq!(Some(string(&case, "Sql")), sql(only_case(&pages).0), "{holder:?}");
        assert_eq!(serde_json::json!(expected.kind), string(&case, "SqlKind"), "{holder:?}: {case:?}");
        let participants = parsed(&case, "Participants");
        let idle = participants.as_array().unwrap().iter().find(|one| one["id"] == "71").unwrap();
        assert!(idle["statements"].to_string().contains("UPDATE dbo.stock_days "), "{holder:?}: {idle:#}");
    }
}

/// A session waits for another one that is just committing, and that one waits for the log itself. Both are shown. One
/// look can't say that the storage is slow.
#[tokio::test(start_paused = true)]
async fn a_session_that_waits_for_a_commit_shows_the_commit_and_what_that_waits_for() {
    let mut server = Server::new(SHOP, vec![]);
    let commits = Member {
        session: 71,
        state: State::Runs { wait: Some("WRITELOG") },
        command: "COMMIT TRANSACTION",
        hash: None,
        sql: "COMMIT TRANSACTION",
        sent: Sent::AsBatch,
        ms: 9_000,
    };
    let waits = Member {
        command: "EXECUTE",
        hash: None,
        sql: "EXECUTE dbo.book_order @id = 17",
        ..waits_for(72, 71, COUNTS_STOCK)
    };
    let members = vec![commits, waits];
    server.chains = vec![Chain { seen_by: 1, members, holder: Holder::Gone, object: "dbo.orders" }];
    server.hours = Some(history(3, &[COUNTS_STOCK], vec![]).await);
    let collector = collected(server, 150).await;

    const HEADLINE: &str = "Session 71 kept 1 request waiting. The longest had waited 4.0 s.";
    let pages = collector.told_about(SHOP, 1).await;
    let (answer, case) = only_case(&pages);
    assert_eq!((answer.headline.as_deref(), answer.status), (Some(HEADLINE), DerivedAttributionStatus::ActorOnly));
    assert_eq!(role(answer), Some(AnsweredStatementKind::Suffered), "{answer:#?}");
    let called = sql(answer).unwrap();
    assert!(called.contains("dbo.book_order") && !called.contains("17"), "{called}");
    assert_eq!(waited(case), [("72", "71", Some("dbo.orders"), Some(4_000))]);
    let commits = case.only(Role::HeadBlocker);
    let [DerivedParticipantStatement::Current { statement }] = commits.statements.as_slice() else {
        panic!("{commits:#?}")
    };
    // Without its values a COMMIT has only its first word, because the name of a transaction can follow it.
    assert_eq!(statement.sql.whole_text(), Some("COMMIT …"));
    let own_wait = commits.sightings.iter().find_map(|seen| seen.wait.as_ref()).unwrap();
    assert_eq!(own_wait.wait_type.as_deref(), Some("WRITELOG"), "{commits:#?}");
    // Slow storage would be a part of the case, or a claim that goes beyond what the server showed. There is neither.
    assert!(case.case.participants.parts.is_empty(), "{case:#?}");
    let beyond = case.case.claims.iter().filter(|claim| claim.kind != DerivedClaimKind::Observed);
    assert_eq!(beyond.count(), 0, "{:#?}", case.case.claims);
    assert!(case.blames_no_statement(), "{case:#?}");
    let printed = printed(&pages);
    for said in [HEADLINE, "COMMIT …", "WRITELOG", "dbo.book_order"] {
        assert!(printed.contains(said), "it doesn't say {said:?}:\n{printed}");
    }
}

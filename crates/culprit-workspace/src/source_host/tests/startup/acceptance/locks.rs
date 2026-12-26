//! Sessions that wait for the lock of another one.
use super::*;

/// Six sessions that one poll saw and nobody finds again, so nobody can prove any more that the statement at the head took
/// the lock. The hour that closes later says how much of all waits for locks the same update had.
#[tokio::test(start_paused = true)]
async fn a_chain_that_is_gone_before_anybody_asks_is_one_case_with_its_head_and_the_share_of_its_update() {
    let mut server = Server::new(SHOP, vec![]);
    let members = vec![
        runs(71, CLOSES_DAYS),
        waits_for(72, 71, CLOSES_DAYS),
        waits_for(73, 72, CLOSES_DAYS),
        waits_for(74, 73, CLOSES_DAYS),
        waits_for(75, 73, CLOSES_DAYS),
        waits_for(76, 73, CLOSES_DAYS),
    ];
    server.chains = vec![Chain { seen_by: 1, members, holder: Holder::Gone, object: "dbo.stock_days" }];
    let hour = vec![ran(CLOSES_DAYS.id, 1_014, 9_000, 4_849), ran(COUNTS_STOCK.id, 100, 9_000, 106)];
    server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], vec![hour]).await);
    let collector = collected(server, UNTIL_THE_HOUR_IS_READ).await;

    let case = incident(&collector, "Lock-wait").await;
    assert_eq!(with_role(&case, "head-blocker"), ["71"]);
    // Who waits in the middle holds up others and is held up too.
    assert_eq!(with_role(&case, "intermediate-blocker"), ["72", "73"]);
    assert_eq!(with_role(&case, "affected"), ["72", "73", "74", "75", "76"], "{case:?}");
    assert_eq!(string(&case, "AttributionStatus"), "actor-only");
    assert_eq!(lock_waits(&case), [(4_849.0, 4_955.0)], "{case:?}");
    let pages = collector.told_about(SHOP, 2).await;
    let told = answers(&pages);
    let first = told.first().and_then(|first| sql(first)).unwrap_or_default();
    assert!(first.contains("dbo.stock_days"), "{}", list(&pages));
    assert!(!format!("{pages:?}").contains("shop_id = 17"), "a value of a customer's statement");
}

/// The transaction shows whether the statement at the head can have taken the lock. Everything else is only what the
/// session ran at the time.
#[tokio::test(start_paused = true)]
async fn only_the_statement_that_took_the_lock_is_called_responsible() {
    for (holder, status) in [
        (Holder::OneStatement, "statement-confirmed"),
        (Holder::OpenTransaction, "actor-only"),
        (Holder::WentOn, "actor-only"),
        (Holder::Gone, "actor-only"),
    ] {
        let mut server = Server::new(SHOP, vec![]);
        let members = vec![runs(71, CLOSES_DAYS), waits_for(72, 71, COUNTS_STOCK)];
        server.chains = vec![Chain { seen_by: 1, members, holder, object: "dbo.stock_days" }];
        server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], vec![]).await);
        let collector = collected(server, 300).await;

        let case = incident(&collector, "Lock-wait").await;
        assert_eq!(string(&case, "AttributionStatus"), status, "{holder:?}: {case:?}");
        let pages = collector.told_about(SHOP, 1).await;
        let told = answers(&pages);
        let [answer] = told.as_slice() else { panic!("{told:?}") };
        let is_proven = holder == Holder::OneStatement;
        assert_eq!(read_with_the_proof(&case).is_some(), is_proven, "{case:?}");
        assert!(answer.headline.as_deref().unwrap().contains("71"), "{holder:?}: {answer:?}");
        assert_eq!(role(answer) == Some(AnsweredStatementKind::Responsible), is_proven, "{holder:?}: {answer:?}");
        let shown = sql(answer).unwrap_or_else(|| panic!("{holder:?}: {answer:?}"));
        assert!(!is_proven || shown.contains("UPDATE dbo.stock_days"), "{holder:?}: {answer:?}");
    }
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

    let case = incident(&collector, "Lock-wait").await;
    assert!(blames_nothing(&case), "{case:?}");
    assert_eq!(with_role(&case, "last-known-blocker"), ["99"], "{case:?}");
    let waits = parsed(&case, "WaitEdges");
    let of = |session: &str| waits.as_array().unwrap().iter().find(|wait| wait["waiter"] == session).unwrap().clone();
    assert_eq!([&of("72")["object"], &of("72")["elapsed_ms"]], [&serde_json::json!("dbo.stock_days"), &"4000".into()]);
    let pages = collector.told_about(SHOP, 1).await;
    let [answer] = answers(&pages)[..] else { panic!("one wait, one case") };
    assert_eq!(answer.status, DerivedAttributionStatus::Unestablished);
    assert_ne!(role(answer), Some(AnsweredStatementKind::Responsible));
    assert!(answer.headline.as_deref().unwrap().contains("99"), "{answer:?}");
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
    for (holder, status, kind, table) in [
        (Holder::LastBatch, "candidates-only", AnsweredStatementKind::SupportedBatch, "UPDATE dbo.stock_days "),
        (Holder::OpenTransaction, "actor-only", AnsweredStatementKind::Suffered, "FROM dbo.stock "),
    ] {
        let mut server = Server::new(SHOP, vec![]);
        let idle = Member { state: State::Sleeps, hash: None, ..runs(71, CLOSES_DAYS) };
        let members = vec![idle, waits_for(72, 71, COUNTS_STOCK)];
        server.chains = vec![Chain { seen_by: 1, members, holder, object: "dbo.stock_days" }];
        server.hours = Some(history(3, &[COUNTS_STOCK], vec![]).await);
        let collector = collected(server, 300).await;

        let case = incident(&collector, "Lock-wait").await;
        assert_eq!(string(&case, "AttributionStatus"), status, "{holder:?}: {case:?}");
        assert_eq!(with_role(&case, "head-blocker"), ["71"], "{holder:?}");
        let pages = collector.told_about(SHOP, 1).await;
        let [answer] = answers(&pages)[..] else { panic!("one wait, one case: {}", list(&pages)) };
        let shown =
            sql(answer).unwrap_or_else(|| panic!("{holder:?}: {answer:?}\n{:#}", parsed(&case, "Participants")));
        assert!(shown.contains(table) && !shown.contains("17"), "{holder:?}: {answer:?}");
        // The server keeps the text of the whole batch, and says of no statement in it that it took the lock.
        assert_eq!(role(answer), Some(kind), "{holder:?}: {answer:?}");
        // The archive says the same in its own columns, for whoever asks it directly.
        assert_eq!(string(&case, "Sql"), shown, "{holder:?}");
        assert_eq!(serde_json::json!(kind), string(&case, "SqlKind"), "{holder:?}: {case:?}");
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

    let case = incident(&collector, "Lock-wait").await;
    let participants = parsed(&case, "Participants");
    let of = |session: &str| participants.as_array().unwrap().iter().find(|one| one["id"] == session).unwrap();
    let commits = of("71").to_string();
    assert!(commits.contains("WRITELOG") && commits.contains("COMMIT TRANSACTION"), "{commits}");
    let [called] = of("72")["statements"].as_array().unwrap().as_slice() else { panic!("{}", of("72")) };
    let called = called["statement"]["sql"]["text"].as_str().unwrap();
    assert!(called.contains("dbo.book_order") && !called.contains("17"), "{called}");
    assert_eq!(parsed(&case, "ResponsibleParts"), serde_json::json!([]), "one look shows no slow storage");
    assert_eq!(string(&case, "AttributionStatus"), "actor-only");
}

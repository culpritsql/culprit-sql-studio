//! Sessions that waited for each other.
use super::*;
use culprit_checks::case::words::member_of_ring;
use culprit_model::finding::Confidence;
use culprit_model::i18n::Message;

fn party(session: i64, query: Query, row: &'static str) -> Party {
    Party { session, hash: query.hash, sql: query.sql, sent: None, row }
}

/// They wait for each other on one table, and SQL Server ends the first one.
async fn told_about_a_deadlock(parties: Vec<Party>) -> Vec<WarehouseWindowReport> {
    let mut server = Server::new(SHOP, vec![]);
    let at = clock::now() + chrono::TimeDelta::seconds(20);
    server.deadlocks = Some(vec![ScriptedDeadlock { at, object: "dbo.stock_days", parties }]);
    collected(server, UNTIL_THE_HOUR_IS_READ).await.told_about(SHOP, 1).await
}

/// Each of these sessions waited with its statement for the next one, and the last for the first. So the list, the opened
/// case and the words show them together, and nothing calls one of them responsible, also not the first, which SQL Server
/// ended.
fn shows_a_ring_without_a_culprit(pages: &[WarehouseWindowReport], members: &[(&str, &str)], headline: &str) {
    let (answer, case) = only_case(pages);
    assert_eq!((answer.kind, answer.headline.as_deref()), (DerivedAnswerKind::Incident, Some(headline)));
    assert_eq!([answer.status, case.case.status], [DerivedAttributionStatus::Ring; 2], "{answer:#?}");
    assert_eq!(answer.confidence, Confidence::High, "the server itself reported it: {answer:#?}");

    let Some(ListedStatements::Ring(listed)) = &answer.statements else { panic!("{answer:#?}") };
    assert_eq!((listed.first.len(), listed.more as usize), (2, members.len() - 2));
    for (at, (shown, (session, sql))) in listed.first.iter().zip(members).enumerate() {
        let words = member_of_ring(shown).iter().map(Message::render).collect::<Vec<_>>();
        let ended = (at == 0).then_some("The server ended it so that the others could go on.");
        let waited = format!("Session {session} waited with this statement.");
        assert_eq!(words, [waited.as_str()].into_iter().chain(ended).collect::<Vec<_>>());
        let text = shown.sql.as_deref().unwrap();
        assert!(text.starts_with(sql) && !text.contains("17") && !shown.is_only_a_batch, "{listed:#?}");
    }

    let edges = case.case.participants.edges.iter().map(|edge| {
        let place = [&edge.object, &edge.index, &edge.mode, &edge.held_mode].map(Option::as_deref);
        (edge.waiter.as_str(), edge.blocker_id(), place)
    });
    let mut edges = edges.collect::<Vec<_>>();
    edges.sort_unstable();
    let place = [Some("shop.dbo.stock_days"), Some("PK"), Some("X"), Some("X")];
    let next = members.iter().cycle().skip(1);
    let around = members.iter().zip(next).map(|((waiter, _), (blocker, _))| (*waiter, Some(*blocker), place));
    assert_eq!(edges, around.collect::<Vec<_>>());

    // Only the first one was ended. Everything else that is said of one is said of the others too.
    let taking_part = case.taking_part();
    assert_eq!((taking_part.entries.len(), taking_part.parts.len()), (members.len(), 0));
    for (at, (session, sql)) in members.iter().enumerate() {
        let one = case.session(session);
        let ended = (at == 0).then_some(Role::Ended);
        assert_eq!(one.all_roles(), ended.into_iter().chain([Role::IntermediateBlocker]).collect(), "{one:#?}");
        let [DerivedParticipantStatement::InRing { statement, relations }] = one.statements.as_slice() else {
            panic!("{one:#?}")
        };
        assert!(statement.sql.whole_text().unwrap().starts_with(sql), "{one:#?}");
        assert!(relations.len() == 1 && one.narrowed.is_empty(), "{one:#?}");
    }

    let printed = printed(pages);
    let first = listed.first.iter().map(|shown| shown.sql.as_deref().unwrap());
    let said = ["index PK of shop.dbo.stock_days", "The server ended it so that the others could go on."];
    for said in first.chain(said).chain([headline]).chain(members.iter().map(|(_, sql)| *sql)) {
        assert!(printed.contains(said), "it doesn't say {said:?}:\n{printed}");
    }
    for blame in ["This statement is responsible.", "This statement may be responsible."] {
        assert!(!printed.contains(blame), "{printed}");
    }
}

/// Each one held what the other one wanted. That SQL Server ended one of them says nothing about whose fault it was.
#[tokio::test(start_paused = true)]
async fn a_deadlock_names_both_statements_and_both_locks_and_blames_nobody() {
    let parties = vec![party(81, SMALLER_ONES[3], "8194443284a0"), party(82, CLOSES_DAYS, "61a06abd401c")];
    let pages = told_about_a_deadlock(parties).await;
    shows_a_ring_without_a_culprit(
        &pages,
        &[("81", "UPDATE dbo.visits SET pages = "), ("82", "UPDATE dbo.stock_days SET closed = ")],
        "These two statements waited for each other, so neither could go on. They belong to Session 81 and Session 82.",
    );
}

/// The list has room for two of them and says that there is one more.
#[tokio::test(start_paused = true)]
async fn a_deadlock_of_three_shows_them_in_the_order_in_which_they_waited_and_blames_nobody() {
    let parties = vec![
        party(81, SMALLER_ONES[3], "8194443284a0"),
        party(82, CLOSES_DAYS, "61a06abd401c"),
        party(83, SMALLER_ONES[2], "a0c936a3c965"),
    ];
    let pages = told_about_a_deadlock(parties).await;
    let members = [
        ("81", "UPDATE dbo.visits SET pages = "),
        ("82", "UPDATE dbo.stock_days SET closed = "),
        ("83", "DELETE FROM dbo.carts WHERE id = "),
    ];
    let headline = "These three statements waited for each other in a circle, so none could go on. They belong to \
                    Session 81, Session 82 and Session 83.";
    shows_a_ring_without_a_culprit(&pages, &members, headline);
    assert!(printed(&pages).contains("And 1 more waited in the same circle."));
}

/// Each deadlock is an incident of its own, and it says how often the same one happened that day. From the third one on, one
/// finding calls it a pattern and links all of them.
#[tokio::test(start_paused = true)]
async fn a_deadlock_that_comes_back_is_an_incident_each_time_and_one_finding_with_its_real_number() {
    let mut server = Server::new(SHOP, vec![]);
    let start = clock::now();
    let deadlock = |seconds| ScriptedDeadlock {
        at: start + chrono::TimeDelta::seconds(seconds),
        object: "dbo.stock_days",
        parties: vec![party(81, SMALLER_ONES[3], "8194443284a0"), party(82, CLOSES_DAYS, "61a06abd401c")],
    };
    server.deadlocks = Some([20, 200, 380].map(deadlock).into());
    let collector = collected(server, UNTIL_THE_HOUR_IS_READ).await;

    let delivered = collector.delivered().await;
    // Every revision of an incident says the same number, and of the first one nobody knew another.
    let mut said = BTreeMap::<&str, BTreeSet<Option<usize>>>::new();
    for revision in &delivered.incidents {
        assert!(string(revision, "Title").contains("Deadlock"), "{revision:?}");
        let claims = claims(revision);
        let sentence =
            |n: &usize| format!("The same deadlock happened at least {n} times in 24 hours, including this one.");
        let times = (1..=4).find(|n| claims.contains(&sentence(n)));
        assert_eq!(times.is_some(), claims.contains("The same deadlock happened"), "{claims}");
        said.entry(string(revision, "EpisodeId")).or_default().insert(times);
    }
    let mut numbers: Vec<_> = said.values().cloned().collect();
    numbers.sort_unstable();
    assert_eq!(numbers, [None, Some(2), Some(3)].map(|times| BTreeSet::from([times])), "{said:#?}");

    let patterns: Vec<&Row> = delivered.findings.iter().filter(|row| string(row, "CheckId") == "deadlocks").collect();
    assert!(!patterns.is_empty(), "nobody says that it comes back");
    for pattern in patterns {
        let linked: BTreeSet<String> =
            serde_json::from_value(parsed(pattern, "Details")["finding"]["facts"]["incidents"].clone()).unwrap();
        assert_eq!(linked, said.keys().map(|id| (*id).to_owned()).collect(), "{pattern:?}");
        assert!(string(pattern, "Title").contains('3') || string(pattern, "Summary").contains('3'), "{pattern:?}");
    }
    let pages = collector.told_about(SHOP, 1).await;
    let told = answers(&pages);
    let findings = told.iter().filter(|answer| answer.kind == DerivedAnswerKind::Finding).count();
    assert_eq!((told.len(), findings), (4, 1), "{}", list(&pages));
}

/// Long statements are normal, and of a statement in a batch the graph often has only the hash. The answer still has both
/// of them: the long one whole, and the other one with its hash. The read of the hour first has the numbers, so the case
/// names the query, and the texts come with its next step. Each of these is news once.
#[tokio::test(start_paused = true)]
async fn a_deadlock_has_the_whole_long_statement_and_gets_the_text_that_its_graph_lacks_from_the_query_history() {
    let columns: Vec<_> = (0..400).map(|column| format!("pages_{column} = 98765")).collect();
    let long: &str = format!("UPDATE dbo.visits SET {} WHERE id = 98765", columns.join(", ")).leak();
    let mut server = Server::new(SHOP, vec![]);
    server.hours = Some(history(3, &[CLOSES_DAYS], vec![vec![ran(CLOSES_DAYS.id, 10, 900, 0)]]).await);
    server.deadlocks = Some(vec![ScriptedDeadlock {
        // The first look of the collector finds it. One that came later would be found only after these 60 seconds.
        at: clock::now() - chrono::TimeDelta::minutes(1),
        object: "dbo.stock_days",
        parties: vec![
            Party { session: 81, hash: SMALLER_ONES[3].hash, sql: long, sent: None, row: "8194443284a0" },
            Party {
                session: 82,
                hash: CLOSES_DAYS.hash,
                sql: CLOSES_DAYS.sql,
                sent: Some("EXECUTE dbo.close_shop @shop = 17"),
                row: "61a06abd401c",
            },
        ],
    }]);
    let collector = collected(server, 60).await;
    let shown = |case: &Row, session: &str| {
        let participants = parsed(case, "Participants");
        let one = participants.as_array().unwrap().iter().find(|one| one["id"] == session).unwrap().clone();
        let [statement] = one["statements"].as_array().unwrap().as_slice() else { panic!("{one:#?}") };
        statement["statement"].clone()
    };
    let before = incident(&collector, "Deadlock").await;
    let [whole, unnamed] = ["81", "82"].map(|session| shown(&before, session));
    let full_sql = whole["sql"]["text"].as_str().unwrap();
    assert!(
        full_sql.len() > 4_096 && full_sql.contains("pages_399 = ") && full_sql.contains("WHERE id = "),
        "{full_sql}"
    );
    assert!(!full_sql.contains("98765"), "{full_sql}");
    assert_eq!(unnamed["query_hash"], CLOSES_DAYS.hash);
    assert!(unnamed["sql"]["text"].is_null(), "the batch isn't the statement: {unnamed:#?}");
    let batch = unnamed["code"].to_string();
    assert!(batch.contains("dbo.close_shop") && !batch.contains("17"), "{batch}");
    assert_eq!(parsed(&before, "WaitEdges").as_array().unwrap().len(), 2);

    works(&collector, UNTIL_THE_HOUR_IS_READ).await;
    let after = incident(&collector, "Deadlock").await;
    let [still, named] = ["81", "82"].map(|session| shown(&after, session));
    assert_eq!(still["sql"], whole["sql"]);
    let text = named["sql"]["text"].as_str().unwrap_or_else(|| panic!("the hour has its text: {named:#}"));
    assert!(text.contains("UPDATE dbo.stock_days SET closed = ") && !text.contains("17"), "{text}");
    assert_eq!((&named["query_hash"], &named["code"]), (&unnamed["query_hash"], &unnamed["code"]));
    assert!(named["history"].to_string().contains("\"41\""), "the row that has the text: {named:#?}");

    // The archive has every revision. A person reads of one deadlock, which is as over as before, with both texts.
    let delivered = collector.delivered().await;
    let mut revisions: Vec<_> = delivered
        .incidents
        .iter()
        .map(|row| {
            let statement = shown(row, "82");
            let has = (statement["history"].to_string().contains("\"41\""), !statement["sql"]["text"].is_null());
            assert_eq!(string(row, "Lifecycle"), "happened");
            (string(row, "Revision"), row["PreviousRevision"].as_str(), has)
        })
        .collect();
    revisions.sort_unstable();
    let told = [("1", None, (false, false)), ("2", Some("1"), (true, false)), ("3", Some("2"), (true, true))];
    assert_eq!(revisions, told, "whether the case names the query, and whether it has the text");
    let pages = collector.told_about(SHOP, 2).await;
    let (_, case) = only_incident(&pages);
    assert_eq!(case.case.participants.entries.len(), 2);
    // The opened case has the whole statement. The list prints bounded excerpts of both.
    for (session, expected) in [("81", full_sql), ("82", text)] {
        let [DerivedParticipantStatement::InRing { statement, .. }] = case.session(session).statements.as_slice()
        else {
            panic!("one statement in the deadlock for session {session}")
        };
        assert_eq!(statement.sql.whole_text(), Some(expected));
    }
    let printed = printed(&pages);
    assert!(printed.contains("UPDATE dbo.visits SET pages_0 = ") && printed.contains(text), "{printed}");
    assert!(!printed.contains("pages_399 = ") && !printed.contains("98765"), "{printed}");
}

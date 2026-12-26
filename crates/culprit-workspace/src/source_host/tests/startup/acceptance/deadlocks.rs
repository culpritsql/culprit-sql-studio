//! Sessions that waited for each other.
use super::*;

/// Each one held what the other one wanted. That SQL Server ended one of them says nothing about whose fault it was.
#[tokio::test(start_paused = true)]
async fn a_deadlock_names_both_statements_and_both_locks_and_blames_nobody_for_being_ended() {
    let mut server = Server::new(SHOP, vec![]);
    let [_, _, _, visits] = SMALLER_ONES;
    let party = |session, query: Query, row| Party { session, hash: query.hash, sql: query.sql, sent: None, row };
    server.deadlocks = Some(vec![ScriptedDeadlock {
        at: clock::now() + chrono::TimeDelta::seconds(20),
        object: "dbo.stock_days",
        parties: [party(81, visits, "8194443284a0"), party(82, CLOSES_DAYS, "61a06abd401c")],
    }]);
    let collector = collected(server, UNTIL_THE_HOUR_IS_READ).await;

    let case = incident(&collector, "Deadlock").await;
    let participants = parsed(&case, "Participants");
    let participants = participants.as_array().unwrap();
    assert_eq!(participants.len(), 2, "{participants:#?}");
    for (session, table) in [("81", "dbo.visits"), ("82", "dbo.stock_days")] {
        let one = participants.iter().find(|one| one["id"] == session).unwrap();
        assert!(one["statements"].to_string().contains(table), "{one:#?}");
    }
    let waits = parsed(&case, "WaitEdges");
    assert_eq!(waits.as_array().unwrap().len(), 2, "each one waits for the other: {waits:#?}");
    let pages = collector.told_about(SHOP, 1).await;
    let told = answers(&pages);
    let [answer] = told.as_slice() else { panic!("{told:?}") };
    assert_eq!(answer.kind, DerivedAnswerKind::Incident);
}

/// Each deadlock is an incident of its own, and it says how often the same one happened that day. From the third one on, one
/// finding calls it a pattern and links all of them.
#[tokio::test(start_paused = true)]
async fn a_deadlock_that_comes_back_is_an_incident_each_time_and_one_finding_with_its_real_number() {
    let mut server = Server::new(SHOP, vec![]);
    let [_, _, _, visits] = SMALLER_ONES;
    let party = |session, query: Query, row| Party { session, hash: query.hash, sql: query.sql, sent: None, row };
    let start = clock::now();
    let deadlock = |seconds| ScriptedDeadlock {
        at: start + chrono::TimeDelta::seconds(seconds),
        object: "dbo.stock_days",
        parties: [party(81, visits, "8194443284a0"), party(82, CLOSES_DAYS, "61a06abd401c")],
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
/// of them: the long one whole, and the other one with its hash, until the read of the hour brings its text.
#[tokio::test(start_paused = true)]
async fn a_deadlock_has_the_whole_long_statement_and_gets_the_text_that_its_graph_lacks_from_the_query_history() {
    let columns: Vec<_> = (0..400).map(|column| format!("pages_{column} = 98765")).collect();
    let long: &str = format!("UPDATE dbo.visits SET {} WHERE id = 98765", columns.join(", ")).leak();
    let mut server = Server::new(SHOP, vec![]);
    server.deadlocks = Some(vec![ScriptedDeadlock {
        at: clock::now() + chrono::TimeDelta::seconds(20),
        object: "dbo.stock_days",
        parties: [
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
    server.hours = Some(history(3, &[CLOSES_DAYS], vec![vec![ran(CLOSES_DAYS.id, 10, 900, 0)]]).await);
    let collector = collected(server, 60).await;
    let shown = |case: &Row, session: &str| {
        let participants = parsed(case, "Participants");
        let one = participants.as_array().unwrap().iter().find(|one| one["id"] == session).unwrap().clone();
        let [statement] = one["statements"].as_array().unwrap().as_slice() else { panic!("{one:#?}") };
        statement["statement"].clone()
    };
    let before = incident(&collector, "Deadlock").await;
    let [whole, unnamed] = ["81", "82"].map(|session| shown(&before, session));
    let text = whole["sql"]["text"].as_str().unwrap();
    assert!(text.len() > 4_096 && text.contains("pages_399 = ") && text.contains("WHERE id = "), "{text}");
    assert!(!text.contains("98765"), "{text}");
    assert_eq!(unnamed["query_hash"], CLOSES_DAYS.hash);
    assert!(unnamed["sql"]["text"].is_null(), "the batch isn't the statement: {unnamed:#?}");
    let batch = unnamed["code"].to_string();
    assert!(batch.contains("dbo.close_shop") && !batch.contains("17"), "{batch}");
    assert_eq!(parsed(&before, "WaitEdges").as_array().unwrap().len(), 2);

    works(&collector, UNTIL_THE_HOUR_IS_READ).await;
    let after = incident(&collector, "Deadlock").await;
    let [still, named] = ["81", "82"].map(|session| shown(&after, session));
    assert_eq!(still["sql"], whole["sql"]);
    let text = named["sql"]["text"].as_str().unwrap();
    assert!(text.contains("UPDATE dbo.stock_days SET closed = ") && !text.contains("17"), "{text}");
    assert_eq!((&named["query_hash"], &named["code"]), (&unnamed["query_hash"], &unnamed["code"]));
    assert!(named["history"].to_string().contains("\"41\""), "the row that has the text: {named:#?}");
}

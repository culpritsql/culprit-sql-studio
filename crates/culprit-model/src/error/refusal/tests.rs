use super::*;
use crate::error_detail::CollectionStop;

#[test]
fn an_unapproved_release_names_the_one_found_and_the_ones_approved() {
    let refusal = SourceRefusal::unapproved_release("SQL Server 2019", &["SQL Server 2022", "Azure SQL Database"]);
    let error = refusal.clone().into_error();
    assert_eq!(
        refusal.message().render(),
        "Culprit doesn't make this read by itself on SQL Server 2019. It is approved for SQL Server 2022 or Azure SQL \
         Database."
    );
    assert_eq!(error.diagnostic().unwrap().refusal, Some(refusal));
    // The server is the same one as before, and it is healthy.
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
    assert_eq!(error.code, ErrorCode::Unsupported);
}

#[test]
fn a_release_from_the_server_stays_one_short_line() {
    let refusal = SourceRefusal::unapproved_release(&format!("MySQL 9\n{}", "x".repeat(500)), &["MySQL 8.4"]);
    let SourceRefusal::UnapprovedRelease { found, .. } = refusal else { panic!("{refusal:?}") };
    assert_eq!(found, format!("MySQL 9{}", "x".repeat(73)));
}

#[test]
fn a_missing_right_a_setting_and_another_product_rest_one_read_and_not_its_server() {
    for (refusal, code, sentence) in [
        (
            SourceRefusal::missing_right(&[DeclaredRight::everywhere("PROCESS")]),
            ErrorCode::PermissionDenied,
            "The login doesn't have the right PROCESS, which this read needs.",
        ),
        (
            SourceRefusal::missing_for_every_read("sys.who_am_i", &[DeclaredRight::everywhere("PROCESS")]),
            ErrorCode::PermissionDenied,
            "The login may not read sys.who_am_i, because it lacks the right PROCESS. Every read asks there first which \
             database answers, so nothing can be collected here without it.",
        ),
        (
            SourceRefusal::switched_off("performance_schema"),
            ErrorCode::Unsupported,
            "This read needs performance_schema to be switched on, and that isn't so on this server.",
        ),
        (
            SourceRefusal::NOT_OFFERED,
            ErrorCode::Unsupported,
            "This kind of server doesn't have what the read asks for, so there is nothing to collect.",
        ),
        (
            // Its engine says what exactly the copy lacks.
            SourceRefusal::only_on_primary(crate::catalog_key!("collection.azure_sql_primary_only")),
            ErrorCode::Unsupported,
            "Background collection requires a confirmed Azure SQL primary replica",
        ),
        (
            SourceRefusal::not_set_up("tools.read", crate::catalog_key!("collection.nobody_wrote_this")),
            ErrorCode::Unsupported,
            "This read needs tools.read, and nobody has set that up on this server yet.",
        ),
    ] {
        let error = refusal.clone().into_error();
        assert_eq!((error.code, error.message.as_str()), (code, sentence));
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
        assert_eq!(error.diagnostic().unwrap().refusal, Some(refusal));
    }
}

/// Whoever gets a masked report has to grant the right, so it still says which one.
#[test]
fn a_masked_copy_names_the_missing_right_and_the_releases() {
    for refusal in [
        SourceRefusal::missing_right(&[DeclaredRight::everywhere("PROCESS")]),
        SourceRefusal::unapproved_release("MySQL 5.7", &["MySQL 8.4", "MariaDB 11.4"]),
    ] {
        let mut shared = refusal.message();
        crate::redact::redact_message_with(&mut shared, &mut |_, _| "?".to_owned());
        assert_eq!(shared.render(), refusal.message().render());
    }
}

/// Whoever knows the first one has to hear of the second.
#[test]
fn only_the_same_refusal_says_the_same_again() {
    let process = SourceRefusal::missing_right(&[DeclaredRight::everywhere("PROCESS")]);
    let select = SourceRefusal::missing_right(&[DeclaredRight::everywhere("SELECT")]);
    assert!(process.repeats(&process.clone()));
    assert!(!process.repeats(&select) && !process.repeats(&SourceRefusal::switched_off("PROCESS")));
}

#[test]
fn a_right_with_another_name_on_each_platform_is_told_with_these_platforms() {
    let rights = [
        DeclaredRight::on_platforms("VIEW SERVER STATE", &["SQL Server", "Azure SQL Managed Instance"]),
        DeclaredRight::on_platforms("VIEW DATABASE STATE", &["Azure SQL Database"]),
    ];
    assert_eq!(
        SourceRefusal::missing_right(&rights).message().render(),
        "The login doesn't have the right VIEW SERVER STATE (SQL Server, Azure SQL Managed Instance) or VIEW DATABASE \
         STATE (Azure SQL Database), which this read needs."
    );
}

/// Only the words of an engine say more than the name. A saved refusal that asks for another text gets the plain one.
#[test]
fn a_text_that_no_engine_wrote_for_a_setting_is_not_shown() {
    let plain = SourceRefusal::switched_off("lock_history");
    assert!(plain.is_worded());
    for words in ["collection.nobody_wrote_this", "collection.read_refused.not_offered"] {
        let switch_on = serde_json::json!({"words": words, "at_once": "SET GLOBAL x = 1;", "configuration": "x=1"});
        let saved = serde_json::json!({"kind": "switched-off", "setting": "lock_history", "switch_on": switch_on});
        let refusal: SourceRefusal = serde_json::from_value(saved).unwrap();
        assert!(!refusal.is_worded(), "{words}");
        assert_eq!(refusal.message(), plain.message(), "{words}");
    }
    for words in ["collection.nobody_wrote_this", "collection.read_refused.switched_off"] {
        let saved = serde_json::json!({"kind": "not-offered", "elsewhere": words});
        let refusal: SourceRefusal = serde_json::from_value(saved).unwrap();
        assert!(!refusal.is_worded(), "{words}");
        assert_eq!(refusal.message(), SourceRefusal::NOT_OFFERED.message(), "{words}");
    }
    let words = crate::catalog_key!("collection.read_refused.not_set_up");
    let plain = SourceRefusal::not_set_up("SEE LOG", words);
    assert!(plain.is_worded());
    let saved = serde_json::json!({"kind": "not-set-up", "needs": "SEE LOG", "words": "collection.nobody_wrote_this"});
    let refusal: SourceRefusal = serde_json::from_value(saved).unwrap();
    assert!(!refusal.is_worded());
    assert_eq!(refusal.message(), plain.message());
    let saved = serde_json::json!({"kind": "only-on-primary", "words": "collection.nobody_wrote_this"});
    let refusal: SourceRefusal = serde_json::from_value(saved).unwrap();
    assert!(!refusal.is_worded());
    assert!(
        refusal.message().render().starts_with("Only the writable primary of this database has what the read asks for")
    );
}

/// The collector stops asking for what a server doesn't have. Any other refusal can end while the server runs.
#[test]
fn only_what_a_server_does_not_have_counts_as_not_offered() {
    let not_offered = |error: crate::Error| error.diagnostic().unwrap().is_not_offered();
    assert!(not_offered(SourceRefusal::NOT_OFFERED.into_error()));
    assert!(not_offered(SourceRefusal::offered_elsewhere("collection.read_refused.not_offered").into_error()));
    assert!(!not_offered(SourceRefusal::switched_off("lock_history").into_error()));
    let primary_only = crate::catalog_key!("collection.azure_sql_primary_only");
    assert!(not_offered(SourceRefusal::only_on_primary(primary_only).into_error()));
    assert!(!not_offered(SourceRefusal::unapproved_release("MySQL 9", &["MySQL 8.4"]).into_error()));
    assert!(!not_offered(crate::locate_error!(CollectionStop::InvalidPage.error())), "it refused nothing");
}

/// For the same right, only the read that says so itself goes without it. Any other read that lacks it has failed.
#[test]
fn only_a_read_that_says_so_itself_waits_for_somebody_to_set_it_up() {
    let words = crate::catalog_key!("collection.read_refused.not_set_up");
    let waits = SourceRefusal::not_set_up("SEE LOG", words).into_error();
    let waits = waits.diagnostic().unwrap();
    assert!(waits.not_set_up().is_some() && !waits.is_not_offered());
    for fault in [
        SourceRefusal::missing_right(&[DeclaredRight::everywhere("SEE LOG")]),
        SourceRefusal::missing_for_every_read("who_am_i", &[DeclaredRight::everywhere("SEE LOG")]),
        SourceRefusal::switched_off("SEE LOG"),
        SourceRefusal::unapproved_release("MySQL 9", &["MySQL 8.4"]),
        SourceRefusal::NOT_OFFERED,
    ] {
        assert!(fault.clone().into_error().diagnostic().unwrap().not_set_up().is_none(), "{fault:?}");
    }
}

#[test]
fn a_server_that_hides_itself_names_the_right_that_shows_it_and_otherwise_what_is_missing() {
    let start = UnplacedAnswer::new("sqlserver_start_time", Some("Hyperscale"));
    let right = SourceRefusal::hidden_server(&start.clone().needs("##MS_ServerStateReader##"));
    assert_eq!(
        right,
        SourceRefusal::MissingRight { rights: vec!["##MS_ServerStateReader##".into()], every_read_asks: None }
    );
    assert_eq!(right.into_error().code, ErrorCode::PermissionDenied);

    let refusal = SourceRefusal::hidden_server(&start);
    assert_eq!(refusal.labels(), ("hidden-server", "sqlserver_start_time".to_owned()));
    let error = refusal.clone().into_error();
    assert_eq!(refusal.message().render(), "On Hyperscale, the server didn't return a usable sqlserver_start_time.");
    assert_eq!(error.diagnostic().unwrap().refusal, Some(refusal));
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
}

/// The login lacks a right, but not for this read. Whoever takes it for a missing right stops asking for an hour.
#[test]
fn an_answer_of_an_unproven_run_is_no_missing_right_and_says_the_same_after_each_report() {
    let start = UnplacedAnswer::new("sqlserver_start_time", None);
    let at = |time: &str| UtcInstant::parse(time).unwrap();
    let refusal =
        SourceRefusal::unproven_run(&start.clone().needs("##MS_ServerStateReader##"), &at("2026-01-05T10:00:00Z"), 0);
    let error = refusal.clone().into_error();
    assert_eq!(
        (error.code, error.message.as_str()),
        (
            ErrorCode::Unsupported,
            "The server answered, but the login lacks ##MS_ServerStateReader##, so nobody knows whether the server was \
             restarted after the trouble was last seen. That's why this answer doesn't count. Culprit asks again when it \
             sees the trouble again."
        )
    );
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
    let later =
        SourceRefusal::unproven_run(&start.clone().needs("##MS_ServerStateReader##"), &at("2026-01-05T10:01:00Z"), 1);
    assert!(refusal != later && later.repeats(&refusal), "only the time and the count are others");

    let unnamed = SourceRefusal::unproven_run(&start, &at("2026-01-05T10:01:00Z"), 1);
    assert!(!unnamed.repeats(&later));
    assert!(unnamed.message().render().starts_with("The server answered, but it doesn't say when it was started, so"));
}

/// Otherwise a server that never proves its run answers the same question after each report, for as long as the trouble lasts.
#[test]
fn the_third_answer_that_does_not_count_is_the_last_one_and_says_so() {
    let start = UnplacedAnswer::new("sqlserver_start_time", None);
    let at = UtcInstant::parse("2026-01-05T10:00:00Z").unwrap();
    let after = |before, hidden: &UnplacedAnswer| SourceRefusal::unproven_run(hidden, &at, before);
    assert_eq!([0, 1, 2].map(|before| after(before, &start).is_final()), [false, false, true]);
    let named = start.clone().needs("##MS_ServerStateReader##");
    assert!(!after(2, &named).repeats(&after(1, &named)), "that nobody asks any more is news");
    assert_eq!(
        after(2, &named).message().render(),
        "The server answered 3 times, but the login lacks ##MS_ServerStateReader##, so nobody knows whether the server was \
         restarted after the trouble was last seen. That's why none of these answers counts. Culprit doesn't ask this \
         question again in this incident."
    );
    assert!(
        after(2, &start).message().render().starts_with("The server answered 3 times, but it doesn't say when it was")
    );
    let missing = SourceRefusal::missing_right(&[DeclaredRight::everywhere("VIEW SERVER STATE")]);
    assert!(!missing.is_final(), "somebody can grant it");
}

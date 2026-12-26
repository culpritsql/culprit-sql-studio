//! A controlled lock wait on a real SQL Server, up to the answer that a person gets.
//!
//! Another program makes the trouble. An event session of the server records which statement took the lock, so nothing in
//! Culprit decides what the right answer is. This test only watches the database and compares.
use super::product_read::{answers, sql};
use super::scripted_server::Collector;
use culprit_model::derived_diagnosis::DerivedAttributionStatus;
use culprit_model::plan::DefinitionPayload;
use culprit_portable_roster::engine_ids;
use serde_json::Value;

fn setting(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is missing"))
}

/// `CULPRIT_CONTROLLED_EVENT` is a file with the server's record: `text`, `begin` and `end` of the statement that took
/// the lock. The program writes it as soon as somebody waits. `CULPRIT_CONTROLLED_SAMPLES` says how many polls and
/// answers the case lasts, and `CULPRIT_CONTROLLED_CONFIRMED` whether the statement has to be proven.
#[tokio::test]
#[ignore = "requires loopback SQL Server with CULPRIT_MSSQL_SOURCE_TEST_PORT, a login and the CULPRIT_CONTROLLED_ settings"]
async fn a_controlled_wait_is_told_with_the_statement_that_the_server_recorded_or_with_none() {
    let (port, database) = (setting("CULPRIT_MSSQL_SOURCE_TEST_PORT"), setting("CULPRIT_CONTROLLED_DATABASE"));
    let login = setting("CULPRIT_CONTROLLED_LOGIN");
    let input = format!("Server=127.0.0.1,{port};Database={database};User Id={login};TrustServerCertificate=True");
    let roster = culprit_portable_roster::builtin_roster();
    let mut connection = crate::connstr::parse_with_roster(&input, &roster).unwrap();
    connection.password = Some(setting("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").into());

    let collector = Collector::of_a_real_server(&database, connection).await;
    collector.samples(setting("CULPRIT_CONTROLLED_SAMPLES").parse().unwrap()).await;
    // The server is asked nothing more, and the last batch would take a quarter of an hour of real time.
    tokio::time::pause();
    collector.delivers_the_rest().await;
    let pages = collector.told_about(&database, 1).await;
    let told = answers(&pages);
    println!("{}", serde_json::to_string_pretty(&told).unwrap());

    let recorded: Value = serde_json::from_slice(&std::fs::read(setting("CULPRIT_CONTROLLED_EVENT")).unwrap()).unwrap();
    let grammar = roster.require(&engine_ids::MSSQL).unwrap().grammar();
    let took_the_lock = DefinitionPayload::sql_with_grammar(recorded["text"].as_str().unwrap(), grammar);
    let DefinitionPayload::Available { text: took_the_lock, .. } = took_the_lock else { panic!("{recorded}") };
    let proven = |status| status == DerivedAttributionStatus::StatementConfirmed;
    let proven = told.iter().filter(|answer| proven(answer.status)).collect::<Vec<_>>();
    for answer in &proven {
        assert_eq!(sql(answer).map(str::trim), Some(took_the_lock.trim()), "a wrong statement is called proven");
    }
    let warning = culprit_model::t!("view.blocking.investigation");
    let mut advice = proven.iter().filter_map(|answer| answer.action.as_deref());
    assert!(advice.all(|action| !action.contains(&warning)), "the advice doubts what is proven: {told:?}");
    let expected = setting("CULPRIT_CONTROLLED_CONFIRMED") == "yes";
    assert_eq!(!proven.is_empty(), expected, "{told:?}");
}

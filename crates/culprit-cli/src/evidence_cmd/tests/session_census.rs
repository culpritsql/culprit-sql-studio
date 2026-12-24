use super::*;

#[test]
fn session_census_selects_only_original_activity_bodies_and_keeps_the_common_read_budget() {
    for format in [Format::Json, Format::Text] {
        let args = analyze_args("session-census", &["--max-rows", "7", "--max-queries", "2"]);
        assert!(args.analysis == Analysis::SessionCensus);
        args.validate_selection().unwrap();
        let request = args.common.request(args.analysis.families(), format).unwrap();
        assert_eq!(request.families, [EvidenceFamily::ActivityObservations]);
        assert_eq!(request.budget.max_rows, 7);
        assert_eq!(request.budget.max_queries, 2);
    }
}

#[tokio::test]
async fn unrelated_population_options_are_rejected_before_archive_configuration_credentials_or_database_access() {
    let mut args = analyze_args("session-census", &["--workload-population", "17"]);
    args.common.config = std::env::temp_dir().join("culprit-census-must-not-read-config.json");
    let error = run(
        EvidenceCommand::Analyze(args),
        &Out::new(Format::Json),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
    assert_eq!(error.message, culprit_model::i18n::t("evidence.cli.population_queries_only", &[]));
}

#[test]
fn a_record_that_is_printed_as_it_was_stored_hides_the_password_in_a_clients_name() {
    use crate::test_support::disclosure_probe::{PASSWORD, SHOWN_CLIENT, stored_client};

    let mut read: culprit_core::telemetry::ActivityCensusRead =
        serde_json::from_str(include_str!("../../../../../fixtures/session-census.native.json")).unwrap();
    read.observations[0].client.as_mut().unwrap().application = Some(stored_client());
    let roster = culprit_portable_roster::builtin_roster();
    let mut printed = Vec::new();
    EvidenceOutput { format: Format::Json, limit: bounded_output::DEFAULT_JSON_BYTES, writer: &mut printed }
        .for_source(&roster, &read.source)
        .emit(&read.observations, String::new)
        .unwrap();
    let printed = String::from_utf8(printed).unwrap();
    assert!(printed.contains(SHOWN_CLIENT) && !printed.contains(PASSWORD), "{printed}");
    assert!(serde_json::to_string(&read.observations).unwrap().contains(PASSWORD), "its digest covers the name");
}

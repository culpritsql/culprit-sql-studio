//! Native round trips through the public adapter contracts.
mod adx;
mod azure;
mod clickhouse;
mod s3;

#[path = "../../../tests/support/http.rs"]
mod http_fixture;

fn sample_recovery(destination: &str, schema: &str) -> culprit_core::evidence::test_support::Recovery {
    let (manifest, row) = culprit_core::evidence::test_support::fixture();
    culprit_core::evidence::test_support::Recovery::capture(destination, schema, manifest.source, vec![row.record], 2)
}

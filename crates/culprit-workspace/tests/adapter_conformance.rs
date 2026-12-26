//! Native round trips through the public adapter contracts.
mod adx;
mod arrivals;
mod azure;
mod clickhouse;
mod contradictions;
mod interval_views;
mod open_incidents;
mod s3;
mod several_analyses;
mod source_rhythm;
mod store_conformance;

#[path = "../../../tests/support/http.rs"]
mod http_fixture;

fn sample_recovery(destination: &str, schema: &str) -> crate::capture_fixtures::Recovery {
    let (manifest, row) = crate::capture_fixtures::fixture();
    crate::capture_fixtures::Recovery::capture(destination, schema, manifest.source, vec![row.record], 2)
}

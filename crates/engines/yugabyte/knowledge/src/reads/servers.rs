//! Which servers the statements are written for.
use crate::{
    family::declared::Product,
    probe::{AshRequests, Identity, Probe},
};
use culprit_model::{
    Result,
    releases::{Release, Releases},
};

/// It brought the views of the whole cluster.
pub(crate) const NEWEST: Release = Release { name: "2026.1", numbers: &[2026, 1] };
/// The live jobs start a server and a cluster of each. https://docs.yugabyte.com/stable/releases/ybdb-releases/
pub const RELEASES: &[Release] = &[Release { name: "2025.2", numbers: &[2025, 2] }, NEWEST];
pub const PRODUCT: Product<Probe> = Product { name: "YugabyteDB", releases: RELEASES, example };
/// The version of PostgreSQL that all of them say they are.
const COMPATIBILITY: u32 = 150_012;

/// Refuse a node that the approval doesn't cover.
pub(super) fn admit(approved: Option<Releases>, version: &str) -> Result<()> {
    // "2026.1.2.0-b0" is a build of 2026.1.
    let series: Vec<_> = version.split('.').map_while(|part| part.parse().ok()).take(2).collect();
    PRODUCT.admit(approved, &series)
}

/// The names in it are examples.
fn example(release: &Release) -> Probe {
    Probe {
        identity: Identity {
            now: "2000-01-01T00:00:00Z".into(),
            started: Some("2000-01-01T00:00:00Z".into()),
            version: release.name.into(),
            compatibility: COMPATIBILITY,
            database: "database".into(),
            oid: 1,
            statement_role: None,
        },
        node: Some("00000000000000000000000000000001".into()),
        cluster: false,
        global: false,
        has_global_views: Releases::Since(NEWEST).covers(release.numbers),
        statements: true,
        statement_schema: Some("public".into()),
        statement_info: true,
        metrics: true,
        rpc_metrics: true,
        ash_requests: AshRequests::WithSession,
    }
}

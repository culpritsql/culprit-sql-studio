use crate::reads::native::runtime_distributions as distributions;
use culprit_protocol::CollectionBudget;
// Seven setup phases + three parameterized identity reads (six phases) + two column reads + parameterized summary
// and histogram reads (four phases) require nineteen phases. Keep the fixed twenty-four phase envelope; native
// cancellation retains separate cleanup admission. Visibility/CPU/overflow probes do not qualify these populations.
const MAX_QUERIES: u32 = 24;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min((2 * distributions::MAX_DIGESTS) as u32),
        page_rows: requested.page_rows.min((2 * distributions::MAX_DIGESTS) as u32),
        page_bytes: requested.page_bytes.min(1024 * 1024),
        total_bytes: requested.total_bytes.min(8 * 1024 * 1024),
        max_sql_bytes: requested.max_sql_bytes.min(16 * 1024),
        statement_timeout_ms: requested.statement_timeout_ms.min(2_000),
        total_timeout_ms: requested.total_timeout_ms.min(10_000),
        ..requested.clone()
    }
}

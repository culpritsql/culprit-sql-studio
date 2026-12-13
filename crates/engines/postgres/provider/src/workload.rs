//! Generic plan execution on the application session borrowed by a scan.
use culprit_model::Result;
use culprit_postgres_knowledge::reads::workload::WorkloadPlanner;
use culprit_protocol::text_query::QueryRead;

pub(crate) struct Planner;

#[async_trait::async_trait]
impl WorkloadPlanner for Planner {
    async fn plan<R: QueryRead>(
        &self,
        client: &mut R,
        statement: &str,
        version: u32,
        elevated: bool,
    ) -> Result<String> {
        crate::generic::plan_json(client, statement, version, elevated, &crate::wire::POLICY.plan).await
    }
}

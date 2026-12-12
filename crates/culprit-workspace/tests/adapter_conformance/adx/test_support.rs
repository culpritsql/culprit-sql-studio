use async_trait::async_trait;
use culprit_core::evidence::NativeRange;
pub(crate) use culprit_core::evidence::test_support::Blobs;
pub(crate) use culprit_core::evidence::test_support::Fault;
pub(crate) use culprit_core::evidence::test_support::Recovery;
pub(crate) use culprit_core::evidence::test_support::cumulative_queries;
pub(crate) use culprit_core::evidence::test_support::fixture;
pub(crate) use culprit_core::evidence::test_support::interval_queries;
pub(crate) use culprit_core::evidence::test_support::waits;
use culprit_core::{Result, telemetry::DeliveryProblem};
use culprit_store_adx::{
    client::{QueryRequest, QueryTransport},
    response::QueryTable,
};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::Mutex;
pub(crate) fn event_grid_sink(
    contract: culprit_evidence::delivery::contract::Contract,
    recovery: std::sync::Arc<dyn culprit_evidence::delivery::recovery::RecoveryRead<NativeRange>>,
    blobs: std::sync::Arc<Blobs>,
    query: std::sync::Arc<dyn QueryTransport>,
    scratch: &std::path::Path,
) -> Result<culprit_workspace::collector::analytical::sink::AnalyticalSink<culprit_core::evidence::NativeRange>> {
    culprit_workspace::collector::analytical::sink::AnalyticalSink::new(
        contract,
        recovery,
        std::sync::Arc::new(culprit_evidence::analytical::indexes::ProjectionIndexWriter::new(blobs.clone())),
        std::sync::Arc::new(culprit_store_adx::sink::AdxStore::new(
            query,
            std::sync::Arc::new(culprit_store_adx::ready::ReadyDispatcher::new(blobs)),
        )?),
        scratch,
        std::sync::Arc::new(culprit_core::evidence::NativePublication),
        culprit_core::evidence::publication_input,
    )
}
pub(super) enum Reply {
    Audit(u64),
    Rows(Vec<Vec<Value>>),
    Failure,
}
#[derive(Default)]
pub(super) struct Queries {
    pub(super) replies: Mutex<VecDeque<Reply>>,
    pub(super) requests: Mutex<Vec<QueryRequest>>,
}
#[async_trait]
impl QueryTransport for Queries {
    fn destination(&self) -> &str {
        "adx:test"
    }
    async fn query(&self, request: QueryRequest) -> Result<QueryTable> {
        let reply = self.replies.lock().unwrap().pop_front().expect("unexpected query");
        let columns = request.columns.clone();
        self.requests.lock().unwrap().push(request);
        let rows = match reply {
            Reply::Audit(count) => vec![vec![json!(count)]],
            Reply::Rows(rows) => rows,
            Reply::Failure => return Err(DeliveryProblem::Transport.error()),
        };
        Ok(QueryTable { columns, response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows })
    }
}

pub(crate) fn returned(schema: &culprit_store_adx::schema::Schema, row: &Value) -> Vec<Value> {
    schema
        .columns()
        .iter()
        .map(|column| {
            let value = &row[&column.name];
            match column.kind {
                culprit_store_adx::projection::ScalarType::JsonContainer => {
                    value.as_str().map_or_else(|| json!(""), |text| json!(text))
                }
                culprit_store_adx::projection::ScalarType::ExactCounter => json!(value.as_str().unwrap_or_default()),
                _ => value.clone(),
            }
        })
        .collect()
}

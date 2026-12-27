use crate::adapter_conformance::store_conformance::{assert_no_alias_hides_a_column, name_at_the_end};
use async_trait::async_trait;
use culprit_core::evidence::NativeRange;
use culprit_evidence::analytical::test_support::Blobs;
use culprit_model::{error::Result, error_detail::DeliveryProblem};
use culprit_store_adx::{
    catalog::SchemaCatalog,
    client::{QueryRequest, QueryTransport},
    response::QueryTable,
};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::{LazyLock, Mutex};
pub(crate) fn event_grid_sink(
    contract: culprit_evidence::delivery::contract::Contract,
    recovery: std::sync::Arc<dyn culprit_evidence::delivery::recovery::RecoveryRead<NativeRange>>,
    blobs: std::sync::Arc<Blobs>,
    query: std::sync::Arc<dyn QueryTransport>,
    scratch: &std::path::Path,
) -> Result<culprit_native_collector::collector::analytical::sink::AnalyticalSink<culprit_core::evidence::NativeRange>>
{
    culprit_native_collector::collector::analytical::sink::AnalyticalSink::new(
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
    Batch { id: String, after: usize, page_rows: usize, remaining: VecDeque<Vec<Value>> },
    Failure,
}
#[derive(Default)]
pub(super) struct Queries {
    pub(super) replies: Mutex<VecDeque<Reply>>,
    pub(super) requests: Mutex<Vec<QueryRequest>>,
}

impl Queries {
    // The reader can cut a page short to stay within the projected byte limit.
    // Serve exactly the ordinals requested by KQL, including on the next page.
    fn response(&self, request: &QueryRequest) -> Result<Vec<Vec<Value>>> {
        let mut replies = self.replies.lock().unwrap();
        let reply = replies.pop_front().expect("unexpected query");
        match reply {
            Reply::Audit(count) => Ok(vec![vec![json!(count)]]),
            Reply::Rows(rows) => Ok(rows),
            Reply::Failure => Err(DeliveryProblem::Transport.error()),
            Reply::Batch { id, after, page_rows, mut remaining } => {
                assert_eq!(request.parameters["pBatch"].as_str(), Some(id.as_str()));
                assert_eq!(request.parameters["pAfter"], json!(after));
                let until = usize::try_from(request.parameters["pUntil"].as_u64().unwrap()).unwrap();
                let count = until.checked_sub(after).unwrap();
                assert!((1..=page_rows).contains(&count));
                let page = remaining.drain(..count).collect();
                if !remaining.is_empty() {
                    replies.push_front(Reply::Batch { id, after: until, page_rows, remaining });
                }
                Ok(page)
            }
        }
    }
}
#[async_trait]
impl QueryTransport for Queries {
    fn destination(&self) -> &str {
        "adx:test"
    }
    async fn query(&self, request: QueryRequest) -> Result<QueryTable> {
        let columns = request.columns.clone();
        if let Some(table) = TABLES.tables().find(|table| table.verification_columns() == columns) {
            assert_no_alias_hides_a_column(&request.text, &aliases(&request.text), table);
        }
        let rows = self.response(&request);
        self.requests.lock().unwrap().push(request);
        let rows = rows?;
        Ok(QueryTable { columns, response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows })
    }
}

static TABLES: LazyLock<SchemaCatalog> = LazyLock::new(|| SchemaCatalog::new().unwrap());

/// The names that a statement gives itself before it says which columns it answers with.
fn aliases(text: &str) -> Vec<&str> {
    let added = text.split('|').filter_map(|step| step.trim_start().strip_prefix("extend "));
    let given = added.flat_map(|step| step.match_indices('=').map(move |(at, _)| (&step[..at], &step[at + 1..])));
    given.filter(|(_, value)| !value.starts_with('=')).map(|(name, _)| name_at_the_end(name.trim_end())).collect()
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

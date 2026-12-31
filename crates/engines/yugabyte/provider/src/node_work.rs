//! One session asks a node who worked there, and stays open until everybody has the answer.
use crate::approval::ReadApproval;
use culprit_model::{GrammarProfile, Result, error::StoppedRead};
use culprit_pgwire_host::{Connector, NativeRead, NoticeRead, ReadSession};
use culprit_protocol::{CollectionBudget, NativeReadContext, SourceShutdown, read_metrics::ClientReadMetrics};
use culprit_read::NativeFrozenCapture;
use culprit_yugabyte_knowledge::{
    node_work::NodeWorkRequest,
    reads::{
        native::node_work::{Endpoint, NodeWorkRead, capture},
        recipes::Route,
    },
};

pub struct NodeWorkReader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    grammar: &'static GrammarProfile,
    request: NodeWorkRequest,
    approval: ReadApproval,
    observed: Option<(NativeReadContext, Option<u64>)>,
}

impl NodeWorkReader {
    pub(crate) fn new(
        connector: Connector,
        request: NodeWorkRequest,
        budget: &CollectionBudget,
        approval: ReadApproval,
    ) -> Self {
        let budget = budget.intersection(&Route::NodeWork.declared().limit);
        let (host, port, grammar) = (connector.host.clone(), connector.port, connector.owner().spec().grammar());
        Self { io: approval.session(connector, budget), host, port, grammar, request, approval, observed: None }
    }
}

#[async_trait::async_trait]
impl<R: NativeRead + NoticeRead> NativeFrozenCapture for NodeWorkReader<R> {
    type Frame = NodeWorkRead;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<NodeWorkRead> {
        self.observed = None;
        let endpoint = Endpoint { host: &self.host, port: self.port, grammar: self.grammar };
        let read = capture(&mut self.io, &endpoint, &self.request, self.approval.rules()).await?;
        self.observed = Some((read.context.clone(), self.io.connection_generation()));
        Ok(read)
    }
    async fn verify(&mut self) -> Result<bool> {
        let Some((context, generation)) = &self.observed else { return Ok(false) };
        let current = self.io.connection_generation();
        if let Some(guard) = self.approval.guard() {
            guard.verify_final(context, current)?;
        }
        Ok(*generation == current)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.metrics()
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        self.io.stopped_read()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

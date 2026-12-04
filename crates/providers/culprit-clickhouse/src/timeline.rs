//! The declared timeline read checks that the closed log window still matches the workload.
use crate::client::Client;
use culprit_clickhouse_knowledge::reads::{DeclaredRead, Identity, LogTimeline, TimelineRead, TimelineRow, Window};
use culprit_core::Result;
use culprit_model::workload::Workload;

pub(crate) async fn attach(client: &Client, owner: &Identity, window: &Window, workload: &mut Workload) -> Result<()> {
    let read = TimelineRead::new(window, workload)?;
    let rows = client.rows::<TimelineRow>(LogTimeline::READ.statements[0], read.parameters()).await?;
    read.attach(rows, owner, workload)
}

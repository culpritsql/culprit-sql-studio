use crate::{client::Client, identity};
use culprit_clickhouse_knowledge::reads::{LiveProcesses, LiveProcessesRead};
use culprit_model::Result;

pub(crate) async fn read(client: &Client) -> Result<LiveProcessesRead> {
    let client = client.session()?;
    let owner = identity::read(&client).await?;
    LiveProcesses::capture(&client, &owner).await
}

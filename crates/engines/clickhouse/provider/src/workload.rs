use crate::{client::Client, identity};
use culprit_clickhouse_knowledge::reads::{ComparedPeriods, WorkloadLog};
use culprit_model::{Period, Result};

pub(crate) async fn periods(client: &Client, baseline: &Period, recent: &Period) -> Result<ComparedPeriods> {
    let session = client.session()?;
    let owner = identity::read(&session).await?;
    WorkloadLog::compare_periods(&session, &owner, baseline, recent, session.endpoint_labels()).await
}

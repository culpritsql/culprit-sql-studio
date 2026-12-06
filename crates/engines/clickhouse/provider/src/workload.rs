//! Project the native period comparison into the existing provider reply.
use crate::{client::Client, identity};
use culprit_clickhouse_knowledge::reads::WorkloadLog;
use culprit_core::changes::{PeriodData, QueryPeriods};
use culprit_model::{Period, Result};

pub(crate) async fn periods(client: &Client, baseline: &Period, recent: &Period) -> Result<PeriodData> {
    let session = client.session()?;
    let owner = identity::read(&session).await?;
    let comparison =
        WorkloadLog::compare_periods(&session, &owner, baseline, recent, session.endpoint_labels()).await?;
    Ok(PeriodData {
        source: comparison.source,
        baseline: baseline.clone(),
        recent: recent.clone(),
        baseline_total: comparison.baseline_total,
        recent_total: comparison.recent_total,
        queries: comparison
            .queries
            .into_iter()
            .map(|query| QueryPeriods {
                query_id: query.family,
                text: query.text,
                baseline: query.baseline,
                recent: query.recent,
                untracked: Some(comparison.limitation.clone()),
                ..Default::default()
            })
            .collect(),
        notes: vec![comparison.limitation],
        ..Default::default()
    })
}

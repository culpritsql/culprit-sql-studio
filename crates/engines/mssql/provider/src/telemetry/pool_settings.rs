//! Six native pool configuration values and the exact database member through which they were observed.
use super::native_clock;
use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{NativeRead, ReadError, ReadSession, invalid_data, source_failure},
    resources::{
        admit_resources,
        pool::{SettingsContext, read_settings},
    },
};
use culprit_model::{Result, StateSourceCoverage, time::ObservationWindow};
use culprit_mssql_knowledge::database_identity::profile;
use culprit_mssql_knowledge::resources::pool::settings::{
    MSSQL_POOL_SETTINGS_SOURCE, PoolSettingsFrame, bounded_budget, permits_settings_subject,
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub type PoolSettingsCapture = Box<dyn NativeFrozenCapture<Frame = PoolSettingsFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    subject: &CollectionSubject,
    requested: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<PoolSettingsCapture> {
    let budget = bounded_budget(requested);
    let io = ReadSession::collection(pool, budget.clone())?;
    from_reader(io, subject, &budget, host, port)
}

fn from_reader<R: NativeRead + 'static>(
    io: R,
    subject: &CollectionSubject,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<PoolSettingsCapture> {
    if !permits_settings_subject(subject) {
        return Err(invalid_data());
    }
    Ok(Box::new(PoolSettingsReader {
        io,
        subject: subject.clone(),
        host,
        port,
        limit: budget.max_snapshot_rows as usize,
        observed: None,
    }))
}

struct PoolSettingsReader<R> {
    io: R,
    subject: CollectionSubject,
    host: String,
    port: u16,
    limit: usize,
    observed: Option<(SettingsContext, String)>,
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for PoolSettingsReader<R> {
    type Frame = PoolSettingsFrame;
    type Work = SourceReadMetrics;

    async fn observe(&mut self) -> Result<PoolSettingsFrame> {
        profile::ensure_supported(&mut self.io).await?;
        let owner = SettingsContext::read(&mut self.io, &self.subject, &self.host, self.port).await?;
        let (from, _) = native_clock(&mut self.io).await?;
        admit_resources(&mut self.io).await.map_err(ReadError::into_error)?;
        let source = MSSQL_POOL_SETTINGS_SOURCE.to_owned();
        let (coverage, values, point) = match read_settings(&mut self.io, &owner, self.limit).await {
            Ok(read) => {
                (StateSourceCoverage::collected(source, read.values.len() as u32), read.values, Some(read.point))
            }
            Err(error) => (source_failure(source, error)?, vec![], None),
        };
        let (until, _) = native_clock(&mut self.io).await?;
        let frame = PoolSettingsFrame {
            target: owner.target.clone(),
            window: ObservationWindow {
                observed_from: culprit_model::UtcInstant::parse(&from).map_err(|_| invalid_data())?,
                observed_until: culprit_model::UtcInstant::parse(&until).map_err(|_| invalid_data())?,
            },
            membership: owner.settings_membership(point),
            coverage,
            values,
        };
        self.observed = Some((owner, until));
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        let (owner, until) = self.observed.as_ref().ok_or_else(invalid_data)?;
        let after = owner.recheck(&mut self.io).await?;
        Ok(owner.confirmed_by(&after, until))
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

#[cfg(test)]
mod tests;

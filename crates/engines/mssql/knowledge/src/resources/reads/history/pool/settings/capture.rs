//! Confirm the native pool and the exact database member through which it was observed.
use super::{Context as SettingsContext, read as read_settings};
use crate::{
    database_identity::profile,
    resources::{
        pool::settings::{MSSQL_POOL_SETTINGS_SOURCE, PoolSettingsFrame, permits_settings_subject},
        reads::admission::admit_resources,
    },
    row::invalid_data,
    session::{FrozenRequest, Opening, ReadError, SqlServerSession, clock as native_clock, source_failure},
};
use culprit_model::{Result, StateSourceCoverage, time::ObservationWindow};
use culprit_protocol::CollectionSubject;

/// The settings that an elastic pool gives its databases.
#[derive(Clone, Copy)]
pub struct PoolSettingsRequest;

impl FrozenRequest for PoolSettingsRequest {
    type Capture = Capture;
    fn capture(self, Opening { subject, budget, host, port, .. }: Opening) -> Result<Capture> {
        if !permits_settings_subject(&subject) {
            return Err(invalid_data());
        }
        Ok(Capture { subject, host, port, limit: budget.max_snapshot_rows as usize, observed: None })
    }
}
pub struct Capture {
    subject: CollectionSubject,
    host: String,
    port: u16,
    limit: usize,
    observed: Option<(SettingsContext, String)>,
}

#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = PoolSettingsFrame;

    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<PoolSettingsFrame> {
        self.observed = None;
        profile::ensure_supported(io).await?;
        let owner = SettingsContext::read(io, &self.subject, &self.host, self.port).await?;
        let (from, _) = native_clock(io).await?;
        admit_resources(io).await.map_err(ReadError::into_error)?;
        let source = MSSQL_POOL_SETTINGS_SOURCE.to_owned();
        let (coverage, values, point) = match read_settings(io, &owner, self.limit).await {
            Ok(read) => {
                (StateSourceCoverage::collected(source, read.values.len() as u32), read.values, Some(read.point))
            }
            Err(error) => (source_failure(source, error, crate::rights::AZURE_STATE.named)?, vec![], None),
        };
        let coverage = coverage.of_unknown_run(owner.hidden.as_ref());
        let (until, _) = native_clock(io).await?;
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
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let (owner, until) = self.observed.as_ref().ok_or_else(invalid_data)?;
        let after = owner.recheck(io).await?;
        Ok(owner.confirmed_by(&after, until))
    }
}

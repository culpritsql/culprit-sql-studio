//! Keep each replication frame and its optional Azure witness under one original owner.
use crate::replication::ReplicationFrame;
use crate::session::FrozenRequest;
use crate::session::Opening;
use crate::{
    local_source::Context,
    row::invalid_data,
    session::{ReadError, SqlServerSession},
};
use culprit_model::{Result, error::ReadStep, time::ObservationBounds};
use culprit_protocol::{CollectionBudget, CollectionStop};

// Worst-case MI: 3 initial + 1 pressure + 2 AG + 1 geo + 3 frame recheck + 3 final.
// Azure HS: 2 initial + 1 pressure + 1 geo + 1 layout + 1 topology + 1 frame + 1 final + 1 topology final = 9 (+1 local-state data query when that native layout is available).
const MAX_READER_QUERIES: u32 = 13;

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        max_snapshot_rows: crate::replication::reads::MAX_REPLICAS as u32,
        max_queries: MAX_READER_QUERIES,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::upper_limits()
    })
}

pub struct Capture {
    limit: usize,
    host: String,
    port: u16,
    original: Option<Observation>,
}

struct Observation {
    owner: Context,
    observed_until: String,
    witness: Option<crate::replication::reads::authority::Witness>,
}

/// How the selected database is replicated.
#[derive(Clone, Copy)]
pub struct ReplicationRequest;

impl FrozenRequest for ReplicationRequest {
    type Capture = Capture;
    fn capture(self, Opening { budget, host, port, .. }: Opening) -> Result<Capture> {
        Ok(Capture { limit: budget.max_snapshot_rows as usize, host, port, original: None })
    }
}

#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = ReplicationFrame;
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<ReplicationFrame> {
        self.original = None;
        if let Some(guard) = io.read_binding() {
            guard.ensure_active()?;
        }
        io.begin_step(ReadStep::Describe);
        let before = Context::read(io, &self.host, self.port).await?;
        if let Some(guard) = io.read_binding() {
            if !before.is_qualified() {
                return Err(CollectionStop::SourceChanged.error());
            }
            guard.bind_native(&before.completed(&before)?, io.connection_generation())?;
        }
        // Azure keeps its native pressure fence. This source-specific route does not relax the generic state
        // adapter's platform/role policy, and boxed SQL/MI never parse an Azure-only pressure view here.
        if before.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            crate::resources::reads::admission::admit_resources(io).await.map_err(ReadError::into_error)?;
        } else if io.read_binding().is_some() {
            crate::resources::reads::instance_admission::admit_instance_resources(io)
                .await
                .map_err(ReadError::into_error)?;
        }
        io.begin_step(ReadStep::Page);
        let mut observed = crate::replication::reads::read_selected(io, before.activity.edition, self.limit).await?;
        let (scope, authority) = if before.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            let remaining = observed.remaining(self.limit);
            let scope = crate::replication::reads::authority::scope(&before).ok();
            let (parts, witness) =
                crate::replication::reads::authority::selected(io, &before, scope.as_ref(), remaining).await?;
            observed.parts.extend(parts);
            (scope, witness)
        } else {
            (None, None)
        };
        io.begin_step(ReadStep::Recheck);
        let after = before.recheck(io, &self.host, self.port).await?;
        if io.read_binding().is_some() && !before.same_source(&after) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = before.completed(&after)?;
        let (rows, sources) = observed.into_records(
            before.is_qualified() && after.is_qualified(),
            before.qualification_error.clone().or(after.qualification_error),
        );
        if authority
            .as_ref()
            .is_some_and(|witness| ObservationBounds::new(&witness.observed_at, &context.observed_until).is_none())
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.original =
            Some(Observation { owner: before, observed_until: context.observed_until.clone(), witness: authority });
        Ok(ReplicationFrame { context, scope, rows, sources })
    }

    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let Observation { owner, observed_until, witness } = self.original.as_ref().ok_or_else(invalid_data)?;
        let after = owner.recheck(io, &self.host, self.port).await?;
        if !owner.same_observed_source(&after) || ObservationBounds::new(observed_until, &after.activity.at).is_none() {
            return Ok(false);
        }
        if let Some(witness) = witness
            && !witness.verify(io, &after).await?
        {
            return Ok(false);
        }
        if let Some(guard) = io.read_binding() {
            if !owner.same_source(&after) {
                return Ok(false);
            }
            guard.verify_final(&owner.completed(&after)?, io.connection_generation())?;
        }
        Ok(true)
    }
}

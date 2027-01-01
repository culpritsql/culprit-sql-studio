//! One bounded request profile on the existing held Activity reader. Errors stop; no profiling is enabled.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-query-profiles-transact-sql
mod declared;

use super::participants::{Check, RequestState};
use super::{ActivityReader, IdentityDetail, current_request_work as request_work};
use crate::plan_capture::layout::{Availability, Layout};
use crate::request_work::execution_profile::{
    ExecutionProfileRead, MAX_EXECUTION_PROFILE_ROWS, MssqlExecutionOperators, MssqlExecutionOperatorsUnavailable,
    MssqlExecutionProfiles, MssqlExecutionProfilesUnavailable, MssqlSelectedWorkers, NativeExecutionFocus,
    NativeExecutionPoint,
};
use crate::request_work::original::MssqlCurrentRequestWork;
use crate::request_work::progress::reads as progress;
use crate::row::invalid_data;
use crate::session::SqlServerSession;
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{ObservationBounds, Result};
use culprit_protocol::CollectionStop;
use culprit_protocol::request_work::RequestOrigin;

use crate::request_work::execution_profile::projection;
use crate::request_work::execution_profile::projection::OriginalCacheInputs;

pub use declared::CurrentExecutionProfile;

struct Detail {
    work: Box<MssqlCurrentRequestWork>,
    statement: DefinitionPayload,
    workers: MssqlSelectedWorkers,
    profiles: MssqlExecutionProfiles,
    original_inputs: Option<Box<OriginalCacheInputs>>,
    request_query_hash: Option<String>,
}
struct SelectedDetail {
    detail: Option<Box<Detail>>,
    checked_until: String,
    binding: FocusedRequestBinding,
    membership: FocusedRequestMembership,
    unavailable: MssqlExecutionProfilesUnavailable,
}
impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn read_current_execution_profile(
        &mut self,
        focus: &NativeExecutionFocus,
    ) -> Result<ExecutionProfileRead> {
        if self.observed {
            return Err(invalid_data());
        }
        self.observed = true;
        let origin = focus.origin.as_origin();
        let before = Box::new(super::database_context::initial(self).await?);
        let scope = request_work::admit(&before, origin)?;
        self.options.identity = IdentityDetail::for_native_edition(before.activity.edition);
        let first = Box::new(self.current_work_point(origin.actor, before.activity.writable).await?);
        let observed_at = first.check.at.clone();
        let selected = self.execution_profile_detail(origin, &before, first).await?;
        let after = Box::new(super::database_context::recheck(self, &before).await?);
        let context = scope.native_context(&before, &after)?;
        if !before.same_sessions(&after) || self.io.connection_generation() != before.connection_generation() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let hidden = before.hides(&after, &[], &context.partition)?;
        let (work, statement, workers, profiles, original_inputs, request_query_hash) = match selected.detail {
            Some(detail) => (
                Some(detail.work),
                detail.statement,
                detail.workers,
                detail.profiles,
                detail.original_inputs,
                detail.request_query_hash,
            ),
            None => {
                // The workers were read before the request changed, and the answer has none of them.
                self.unread.clear();
                (
                    None,
                    DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                    MssqlSelectedWorkers::NotCollected,
                    MssqlExecutionProfiles::Unavailable { reason: selected.unavailable },
                    None,
                    None,
                )
            }
        };
        let mut point = Box::new(NativeExecutionPoint {
            context,
            focus: Box::new(focus.clone()),
            observed_at,
            checked_until: selected.checked_until,
            binding: selected.binding,
            membership: selected.membership,
            statement,
            work,
            workers,
            profiles,
            relational_inputs: None,
        });
        let (operators, inputs) = projection::from_point(
            &point,
            request_query_hash.as_deref(),
            original_inputs,
            &before.activity.database.database,
            self.io.engine().grammar(),
        );
        point.relational_inputs = inputs;
        if let MssqlExecutionProfiles::Observed { operators: selected, .. } = &mut point.profiles {
            *selected = operators;
        }
        if !point.is_valid() {
            return Err(invalid_data());
        }
        Ok(ExecutionProfileRead { point, hidden, unread_counts: self.unread_of_record() })
    }
    async fn execution_profile_detail(
        &mut self,
        origin: RequestOrigin<'_>,
        owner: &crate::local_source::Context,
        mut first: Box<request_work::Point>,
    ) -> Result<SelectedDetail> {
        let recorded = origin.recorded_statement()?;
        let state = first.check.selector_state(origin.actor, recorded);
        if state != RequestState::SameStatement {
            return Ok(unavailable(&first.check, state));
        }
        let (_, plan) = first.check.identities(&first.check).ok_or_else(invalid_data)?;
        let Some(plan) = plan else {
            let after = self.current_work_point(origin.actor, owner.activity.writable).await?;
            if after.check.selector_state(origin.actor, recorded) != RequestState::SameStatement {
                return Ok(unavailable(&after.check, after.check.selector_state(origin.actor, recorded)));
            }
            let mut work = first.work.take().ok_or_else(invalid_data)?;
            self.unread.append(&mut first.unread);
            work.checked_until = after.check.at.clone();
            return Ok(SelectedDetail {
                checked_until: after.check.at,
                binding: FocusedRequestBinding::Matched,
                membership: FocusedRequestMembership::Observed,
                unavailable: MssqlExecutionProfilesUnavailable::PlanUnavailable,
                detail: Some(Box::new(Detail {
                    work: Box::new(work),
                    statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                    workers: MssqlSelectedWorkers::NotCollected,
                    profiles: MssqlExecutionProfiles::Unavailable {
                        reason: MssqlExecutionProfilesUnavailable::PlanUnavailable,
                    },
                    original_inputs: None,
                    request_query_hash: first.check.query_hash().map(str::to_owned),
                })),
            });
        };
        let connection = owner.connection_generation();
        let workers = self.selected_worker_point(owner, origin.actor).await;
        let workers_before = self.unless_refused(connection, workers)?;
        let layout = Layout::read_selected_profiles(&mut self.io).await?;
        if layout.request_page_server_read_capability != owner.activity.request_page_server_read_capability {
            return Err(CollectionStop::SourceChanged.error());
        }
        let cache_before = self.current_execution_cache(origin, &plan, owner.activity.writable).await?;
        let limit = profile_limit(&self.options.budget);
        if limit == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        let profiles = match layout.profiles {
            Availability::Available => {
                let read = progress::selected::read(&mut self.io, owner, &first.check, &plan, limit).await;
                self.unless_refused(connection, read)?.unwrap_or(progress::selected::SelectedProfiles::Unavailable(
                    MssqlExecutionProfilesUnavailable::PermissionDenied,
                ))
            }
            Availability::Absent => {
                progress::selected::SelectedProfiles::Unavailable(MssqlExecutionProfilesUnavailable::LayoutUnavailable)
            }
            Availability::Hidden => {
                progress::selected::SelectedProfiles::Unavailable(MssqlExecutionProfilesUnavailable::MetadataHidden)
            }
        };
        let workers = match workers_before {
            Some(before) => {
                let after = self.selected_worker_point(owner, origin.actor).await;
                self.unless_refused(connection, after)?.map(|after| MssqlSelectedWorkers::Observed { before, after })
            }
            None => None,
        }
        .unwrap_or(MssqlSelectedWorkers::PermissionDenied);
        let cache_after = if let request_work::CacheReading::Unavailable(reason) = &cache_before {
            request_work::CacheReading::Unavailable(*reason)
        } else {
            self.current_execution_cache(origin, &plan, owner.activity.writable).await?
        };
        let after = self.current_work_point(origin.actor, owner.activity.writable).await?;
        let state = after.check.selector_state(origin.actor, recorded);
        if state != RequestState::SameStatement {
            return Ok(unavailable(&after.check, state));
        }
        if ObservationBounds::new(&first.check.at, &after.check.at).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let mut work = first.work.take().ok_or_else(invalid_data)?;
        self.unread.append(&mut first.unread);
        work.checked_until = after.check.at.clone();
        work.request_plan = first.check.identities(&after.check).and_then(|(_, plan)| plan);
        let caches = (cache_before, cache_after);
        let cached = self.cached_work(caches, recorded, work.request_plan.as_ref()).await?;
        let statement = cached.statement;
        work.current_plan = cached.plan;
        // What the tables and the parameters of a statement are called, only its own database says.
        let original_inputs = cached.original.filter(|input| {
            input.context.database_id == owner.database_id
                && projection::original_context_matches(&input.context, first.check.query_hash())
        });
        if let Some(original) = &original_inputs {
            let mut bindings = crate::plan_cache::reads::relational_inputs::Bindings::default();
            if !bindings.admit(&original.context)? {
                return Err(invalid_data());
            }
            // Independent plan→original SQL-token proof follows both selected payload endpoints and the finished runs.
            // An errored/unconfirmed read returns immediately; final native verification is never skipped.
            bindings.require_verified(&mut self.io).await?;
        }
        let profiles = match profiles {
            _ if work.request_plan.is_none() => {
                MssqlExecutionProfiles::Unavailable { reason: MssqlExecutionProfilesUnavailable::PlanChanged }
            }
            progress::selected::SelectedProfiles::Unavailable(reason) => MssqlExecutionProfiles::Unavailable { reason },
            progress::selected::SelectedProfiles::Observed(read) => MssqlExecutionProfiles::Observed {
                observed_from: read.observed_from,
                observed_until: read.observed_until,
                rows: read.rows,
                limited: read.limited,
                operators: MssqlExecutionOperators::Unavailable {
                    reason: MssqlExecutionOperatorsUnavailable::SelectedPlanUnavailable,
                },
            },
        };
        Ok(SelectedDetail {
            checked_until: after.check.at,
            binding: FocusedRequestBinding::Matched,
            membership: FocusedRequestMembership::Observed,
            unavailable: MssqlExecutionProfilesUnavailable::NotObserved,
            detail: Some(Box::new(Detail {
                work: Box::new(work),
                statement,
                workers,
                profiles,
                original_inputs,
                request_query_hash: first.check.query_hash().map(str::to_owned),
            })),
        })
    }
}
fn profile_limit(budget: &culprit_protocol::CollectionBudget) -> usize {
    (budget.max_snapshot_rows as usize / 2).min(MAX_EXECUTION_PROFILE_ROWS)
}

fn unavailable(check: &Check, state: RequestState) -> SelectedDetail {
    let (binding, membership, reason) = match state {
        RequestState::Missing => (
            FocusedRequestBinding::Matched,
            FocusedRequestMembership::NotObserved,
            MssqlExecutionProfilesUnavailable::NotObserved,
        ),
        RequestState::Changed => (
            FocusedRequestBinding::ParticipantChanged,
            FocusedRequestMembership::NotObserved,
            MssqlExecutionProfilesUnavailable::ParticipantChanged,
        ),
        _ => (
            FocusedRequestBinding::Matched,
            FocusedRequestMembership::Unavailable,
            MssqlExecutionProfilesUnavailable::UnverifiedParticipant,
        ),
    };
    SelectedDetail { detail: None, checked_until: check.at.clone(), binding, membership, unavailable: reason }
}

#[cfg(test)]
mod tests;

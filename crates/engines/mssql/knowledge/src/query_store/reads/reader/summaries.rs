//! One fully drained native summary owns its observed groups and every selected workload derived from them.
use super::*;
use crate::query_store::reads::replicas::Population;
use culprit_model::workload::RuntimePopulationMembership;
use culprit_model::{Error, ErrorCode};
use std::collections::{BTreeSet, HashMap};

impl<R: SqlServerSession> Reader<R> {
    pub(super) async fn load_summaries(&mut self, minutes: u32) -> Result<()> {
        self.admit()?;
        if let Some(result) = &self.summaries {
            if self.window.current().is_none_or(|window| !window.matches_request(minutes)) {
                return Err(invalid_data());
            }
            return result.as_ref().map(|_| ()).map_err(Clone::clone);
        }
        let window = match self.native_window(minutes).await {
            Ok(window) => window,
            Err(error) => {
                self.summary_failed(&error);
                return Err(error);
            }
        };
        if self.membership.relies_on_summaries() {
            let membership = window.start.as_deref().zip(window.end.as_deref()).and_then(|(from, until)| {
                Some(RuntimePopulationMembership::ObservedWindow {
                    from: culprit_model::UtcInstant::parse(from).ok()?,
                    until: culprit_model::UtcInstant::parse(until).ok()?,
                })
            });
            if membership.is_none_or(|membership| !membership.is_valid()) {
                let error = unobserved();
                self.summary_failed(&error);
                return Err(error);
            }
        }
        let layout = self.profile.observed().ok_or_else(invalid_data)?;
        let chooses_by_rows = self.chooses_by_rows();
        let population = if self.batch.is_some() || chooses_by_rows {
            if layout.partitioned { Population::AllGroups } else { Population::Unpartitioned }
        } else {
            self.layout.ok_or_else(invalid_data)?.population
        };
        let result = self
            .read(
                &runtime::summary_sql(layout.tempdb, layout.log_bytes, layout.page_server_reads, population),
                vec![window.parameter()],
                MAX_RESULT_ROWS,
            )
            .await
            .and_then(|rows| {
                let mut unread_counts = Vec::new();
                let summaries = crate::row::decode_rows(&rows, &mut unread_counts, PlanSummary::decode)?;
                self.unread_counts = unread_counts;
                self.validate_summaries(&summaries, population)?;
                if chooses_by_rows {
                    let between = window.start.as_deref().zip(window.end.as_deref());
                    self.membership.choose_by(summaries.iter().map(|row| row.population), between)?;
                }
                Ok(summaries)
            });
        if let Err(error) = &result {
            self.summary_failed(error);
        }
        if self.retirement_reason().is_none() {
            self.summaries = Some(result.clone());
        }
        result.map(|_| ())
    }

    fn summary_failed(&mut self, error: &Error) {
        self.observe_failure(error);
        if self.membership.relies_on_summaries() {
            // Failed observed membership cannot authorize a later dataset or an independent fallback read.
            self.retire(error);
        } else if self.chooses_by_rows() && self.profile.has_no_secondary() {
            // Without a secondary there's nothing to choose. Then the user has to see the failure, not a question.
            if let Err(error) = self.membership.choose_by(std::iter::empty(), None) {
                self.retire(&error);
            }
        }
    }

    pub(super) fn summaries(&self) -> Result<&[PlanSummary]> {
        self.summaries.as_ref().ok_or_else(invalid_data)?.as_deref().map_err(Clone::clone)
    }

    fn validate_summaries(&mut self, summaries: &[PlanSummary], expected: Population) -> Result<()> {
        let mut queries = HashMap::new();
        let mut plans = HashMap::new();
        let mut observed = BTreeSet::new();
        for summary in summaries {
            let membership = if matches!(self.membership, Membership::AwaitingSummaries) {
                matches!(summary.population, Population::ReplicaGroup(_))
            } else {
                match summary.population {
                    Population::ReplicaGroup(_) => self.membership.catalog().is_some_and(|catalog| {
                        summary.population.identity().ok().flatten().is_some_and(|identity| catalog.contains(&identity))
                    }),
                    Population::Unpartitioned => self.profile.observed().is_some_and(|layout| !layout.partitioned),
                    Population::AllGroups => false,
                }
            };
            if !membership
                || expected != Population::AllGroups && summary.population != expected
                || self.profile.observed().is_none_or(|layout| {
                    summary.page_server_reads.statistics().availability != layout.page_server_reads
                })
                || !summary.identity.is_valid()
                || !summary.plan_identity.is_valid()
                || !observed.insert((summary.population, summary.plan_id.clone()))
                || queries
                    .insert(summary.identity.query_id.clone(), &summary.identity)
                    .is_some_and(|identity| identity != &summary.identity)
                || plans
                    .insert(summary.plan_id.clone(), &summary.plan_identity)
                    .is_some_and(|identity| identity != &summary.plan_identity)
            {
                return Err(self.source_changed());
            }
        }
        Ok(())
    }

    /// The rows of all groups, if only they say whose work a question means: the server lists no group, or the question names
    /// none of several. Without them the group is known already.
    pub(in crate::query_store::reads) async fn rows_that_choose(
        &mut self,
        of_all_groups: &str,
        between: (&str, &str),
    ) -> Result<Option<Vec<NativeRow>>> {
        let native = self.native_layout().await?;
        self.prepare_population_catalog(native).await?;
        if matches!(self.membership, Membership::Observed(_)) || !self.chooses_by_rows() {
            return Ok(None);
        }
        let rows = self.read_rows(of_all_groups).await?;
        let wrote = rows.iter().map(Population::from_row).collect::<Result<Vec<_>>>()?;
        let is_listed = |group: &Population| {
            let id = group.identity().ok().flatten();
            self.membership.catalog().is_none_or(|listed| id.is_some_and(|id| listed.contains(&id)))
        };
        if !wrote.iter().all(is_listed) {
            return Err(self.source_changed());
        }
        if let Err(error) = self.membership.choose_by(wrote.into_iter(), Some(between)) {
            self.retire(&error);
            return Err(error);
        }
        Ok(Some(rows))
    }

    pub(super) fn select_observed_population(&self) -> Result<Population> {
        let catalog = self
            .population_catalog()
            .filter(|catalog| {
                catalog.is_valid() && matches!(catalog.membership, RuntimePopulationMembership::ObservedWindow { .. })
            })
            .ok_or_else(unobserved)?;
        let selected = match &self.requested_population {
            Some(selected) if catalog.contains(selected) => selected,
            Some(_) => {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    culprit_model::t!("provider.mssql.query_store.population_missing"),
                ));
            }
            None if catalog.populations.len() == 1 => &catalog.populations[0].identity,
            None => {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    culprit_model::t!("provider.mssql.query_store.population_required"),
                ));
            }
        };
        Ok(Population::ReplicaGroup(super::super::replicas::requested_group(selected)?))
    }

    pub(super) fn refresh_observed_window(&mut self) -> Result<()> {
        if !self.membership.relies_on_summaries() {
            return Ok(());
        }
        let window = self.window.current().ok_or_else(invalid_data)?;
        let (Some(from), Some(until)) = (&window.start, &window.end) else {
            return Err(self.source_changed());
        };
        let Membership::Observed(catalog) = &mut self.membership else { return Err(unobserved()) };
        catalog.membership = RuntimePopulationMembership::ObservedWindow {
            from: culprit_model::UtcInstant::parse(from)?,
            until: culprit_model::UtcInstant::parse(until)?,
        };
        if !catalog.is_valid() {
            return Err(self.source_changed());
        }
        Ok(())
    }
}

pub(super) fn unobserved() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("provider.mssql.query_store.population_unobserved"))
}

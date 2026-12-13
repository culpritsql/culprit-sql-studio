//! Only the originally admitted activity population can select paired task reads.
use super::{NativePageWaitSnapshot, PageWaitRelation, PageWaitRequestState, RequestPageEvidence};
use culprit_model::SharedResourceIdentity;
use culprit_protocol::{NativeReadContext, SourcePartition, request_work::NativeRequestOrigin};

pub use culprit_mssql_portable::reports::page_holders::ActivityRequestSelector;
pub trait ActivityPageRoster: Sized {
    fn is_valid(&self) -> bool;
    fn is_canonical(requests: &[Self]) -> bool;
}

impl ActivityPageRoster for ActivityRequestSelector {
    fn is_valid(&self) -> bool {
        self.key.is_valid() && self.key.request.is_some() && self.statement_identity.is_valid()
    }

    /// A canonical full roster has one statement token per exact native request generation.
    fn is_canonical(requests: &[Self]) -> bool {
        !requests.is_empty()
            && requests.len() <= culprit_protocol::activity::MAX_ACTIVITY_FRAME_OBSERVATIONS
            && requests.iter().all(Self::is_valid)
            && requests.windows(2).all(|pair| pair[0].key < pair[1].key)
    }
}

pub enum PagePopulationSelection<'a> {
    None,
    Paired { original: &'a NativeReadContext, requests: &'a [ActivityRequestSelector] },
    Focused { valid_for_subject: bool },
}

pub enum PagePopulation {
    Database,
    SharedTempdb(SharedResourceIdentity),
    Paired { original: Box<NativeReadContext>, requests: Vec<ActivityRequestSelector> },
    Focused { lookup: Box<PageWaitLookup>, shared: Option<(SharedResourceIdentity, SourcePartition)> },
}

impl PagePopulation {
    /// Admit a SQL Server page-wait target population from the caller's subject, partition and selection.
    pub fn admit(
        subject: &culprit_protocol::CollectionSubject,
        partition: Option<&SourcePartition>,
        selection: PagePopulationSelection<'_>,
        resolve_lookup: impl FnOnce() -> culprit_model::Result<PageWaitLookup>,
    ) -> culprit_model::Result<Self> {
        use culprit_model::SharedResourceKind;
        use culprit_protocol::CollectionSubject;
        match (subject, selection, partition) {
            (CollectionSubject::Database, PagePopulationSelection::None, None) => Ok(Self::Database),
            (CollectionSubject::Shared { resource }, PagePopulationSelection::None, None)
                if resource.kind == SharedResourceKind::Instance =>
            {
                Ok(Self::SharedTempdb(resource.clone()))
            }
            (CollectionSubject::Database, PagePopulationSelection::Paired { original, requests }, None) => {
                Ok(Self::Paired { original: Box::new(original.clone()), requests: requests.to_vec() })
            }
            (subject, PagePopulationSelection::Focused { valid_for_subject: true }, partition) => {
                let shared = match (subject, partition) {
                    (CollectionSubject::Database, None) => None,
                    (CollectionSubject::Shared { resource }, Some(partition))
                        if resource.kind == SharedResourceKind::Instance =>
                    {
                        Some((resource.clone(), partition.clone()))
                    }
                    _ => return Err(crate::row::invalid_data()),
                };
                Ok(Self::Focused { lookup: Box::new(resolve_lookup()?), shared })
            }
            _ => Err(crate::row::invalid_data()),
        }
    }
}

pub struct PagePopulationRead {
    pub context: NativeReadContext,
    pub snapshot: NativePageWaitSnapshot,
    pub limited: bool,
    pub task_visibility_unavailable: bool,
    pub focus: Option<PageWaitFocusCheck>,
}

impl PagePopulationRead {
    /// Row caps take precedence over missing task visibility when recording why a page-wait read stopped.
    pub fn stopped(&self) -> Option<culprit_protocol::CollectionStop> {
        if self.limited {
            Some(culprit_protocol::CollectionStop::RowLimit)
        } else {
            self.task_visibility_unavailable.then_some(culprit_protocol::CollectionStop::SourceUnavailable)
        }
    }
}

/// The host authenticates the parent receipt. The reader needs only these original native coordinates.
pub struct PageWaitLookup {
    pub origin: NativeRequestOrigin,
    pub epoch: String,
    pub query_hash: Option<String>,
    pub wait_type: String,
    pub resource: culprit_model::wait_resources::ObservedWaitResource,
}

pub struct PageWaitFocusCheck {
    pub observed_from: String,
    pub observed_until: String,
    pub request: PageWaitRequestState,
    pub wait: PageWaitRelation,
}
/// A focused recheck is bounded to one coordinator. A later check can
/// supersede that point, so absence at the end does not require an empty read.
pub fn matches_focused_snapshot<D>(
    snapshot: &culprit_protocol::StateSnapshotDescription<D>,
    observed_from: &str,
    observed_until: &str,
) -> bool {
    snapshot.records <= 1
        && snapshot.observed_from == observed_from
        && snapshot.observed_until == observed_until
        && super::validates_target_coverage(&snapshot.sources)
}

impl PageWaitFocusCheck {
    pub fn is_valid_after(&self, original_at: &str) -> bool {
        use culprit_model::time::ObservationBounds;
        ObservationBounds::new(original_at, &self.observed_from).is_some()
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
            && self.request.admits_wait_relation(self.wait)
    }
    pub fn permits_page_lookup(&self, original_at: &str) -> bool {
        self.is_valid_after(original_at) && self.request.permits_page_lookup(self.wait)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::DatabaseIdentity;
    use culprit_model::{ActivityKey, NativeIdentity};
    use culprit_protocol::CollectionStop;

    fn population_read(limited: bool, task_visibility_unavailable: bool) -> PagePopulationRead {
        PagePopulationRead {
            context: NativeReadContext {
                target: DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
                partition: SourcePartition::Target,
                database_writable: Some(true),
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
            },
            snapshot: NativePageWaitSnapshot {
                source: "page_wait_targets".into(),
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
                observations: Vec::new(),
            },
            limited,
            task_visibility_unavailable,
            focus: None,
        }
    }

    #[test]
    fn page_population_stop_prefers_row_limit_over_task_visibility_unavailable() {
        assert_eq!(population_read(true, true).stopped(), Some(CollectionStop::RowLimit));
        assert_eq!(population_read(false, true).stopped(), Some(CollectionStop::SourceUnavailable));
        assert_eq!(population_read(false, false).stopped(), None);
    }

    #[test]
    fn page_population_admission_enforces_subject_selection_and_partition_rules() {
        use culprit_model::{
            NativeActivityIdentity, SharedResourceKind,
            wait_resources::{ObservedWaitResource, WaitResourceKind},
        };
        use culprit_protocol::CollectionSubject;

        let instance = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("ns"),
            native: NativeIdentity::new("inst"),
        };
        let pool = SharedResourceIdentity { kind: SharedResourceKind::Pool, ..instance.clone() };
        let context = population_read(false, false).context;
        let selector = ActivityRequestSelector {
            key: ActivityKey {
                session: NativeActivityIdentity { id: "51".into(), generation: "1".into() },
                request: Some(NativeActivityIdentity { id: "0".into(), generation: "1".into() }),
                transaction: None,
            },
            statement_identity: NativeIdentity::new("stmt-1"),
        };
        let lookup = || PageWaitLookup {
            origin: culprit_protocol::request_work::RequestOrigin {
                target: &context.target,
                partition: &context.partition,
                database_writable: context.database_writable,
                observed_at: "2026-01-01T00:00:00Z",
                actor: &selector.key,
                statement_identity: &selector.statement_identity,
            }
            .into_owned(),
            epoch: "2026-01-01T00:00:00Z".into(),
            query_hash: Some("0x01".into()),
            wait_type: "PAGELATCH_EX".into(),
            resource: ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new("2:1:1") },
        };
        let never_lookup = || -> culprit_model::Result<PageWaitLookup> {
            panic!("lookup must not run when subject/selection/partition validation rejects the request")
        };

        assert!(matches!(
            PagePopulation::admit(&CollectionSubject::Database, None, PagePopulationSelection::None, never_lookup)
                .unwrap(),
            PagePopulation::Database
        ));
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Database,
                Some(&SourcePartition::Target),
                PagePopulationSelection::None,
                never_lookup,
            )
            .is_err()
        );
        assert!(matches!(
            PagePopulation::admit(
                &CollectionSubject::Shared { resource: instance.clone() },
                None,
                PagePopulationSelection::None,
                never_lookup,
            )
            .unwrap(),
            PagePopulation::SharedTempdb(ref resource) if resource == &instance
        ));
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Shared { resource: pool.clone() },
                None,
                PagePopulationSelection::None,
                never_lookup,
            )
            .is_err()
        );
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Shared { resource: instance.clone() },
                Some(&SourcePartition::Target),
                PagePopulationSelection::None,
                never_lookup,
            )
            .is_err()
        );

        let paired = PagePopulationSelection::Paired { original: &context, requests: std::slice::from_ref(&selector) };
        assert!(matches!(
            PagePopulation::admit(&CollectionSubject::Database, None, paired, never_lookup).unwrap(),
            PagePopulation::Paired { ref original, ref requests }
                if original.as_ref() == &context && requests == &vec![selector.clone()]
        ));
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Shared { resource: instance.clone() },
                None,
                PagePopulationSelection::Paired { original: &context, requests: std::slice::from_ref(&selector) },
                never_lookup,
            )
            .is_err()
        );
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Database,
                Some(&SourcePartition::Target),
                PagePopulationSelection::Paired { original: &context, requests: std::slice::from_ref(&selector) },
                never_lookup,
            )
            .is_err()
        );

        let focused_db = PagePopulation::admit(
            &CollectionSubject::Database,
            None,
            PagePopulationSelection::Focused { valid_for_subject: true },
            || Ok(lookup()),
        )
        .unwrap();
        assert!(matches!(
            focused_db,
            PagePopulation::Focused { ref lookup, shared: None } if lookup.wait_type == "PAGELATCH_EX"
        ));
        let shared_partition =
            SourcePartition::InstanceLocal { member: Some(instance.clone()), epoch: Some("1".into()) };
        let focused_shared = PagePopulation::admit(
            &CollectionSubject::Shared { resource: instance.clone() },
            Some(&shared_partition),
            PagePopulationSelection::Focused { valid_for_subject: true },
            || Ok(lookup()),
        )
        .unwrap();
        assert!(matches!(
            focused_shared,
            PagePopulation::Focused { ref lookup, shared: Some((ref resource, ref partition)) }
                if lookup.wait_type == "PAGELATCH_EX" && resource == &instance && partition == &shared_partition
        ));
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Database,
                Some(&SourcePartition::Target),
                PagePopulationSelection::Focused { valid_for_subject: true },
                never_lookup,
            )
            .is_err()
        );
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Shared { resource: instance.clone() },
                None,
                PagePopulationSelection::Focused { valid_for_subject: true },
                never_lookup,
            )
            .is_err()
        );
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Shared { resource: pool },
                Some(&shared_partition),
                PagePopulationSelection::Focused { valid_for_subject: true },
                never_lookup,
            )
            .is_err()
        );
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Database,
                None,
                PagePopulationSelection::Focused { valid_for_subject: false },
                never_lookup,
            )
            .is_err()
        );
        assert!(
            PagePopulation::admit(
                &CollectionSubject::Database,
                None,
                PagePopulationSelection::Focused { valid_for_subject: true },
                || Err(crate::row::invalid_data()),
            )
            .is_err()
        );
    }
}

//! Native families sampled for an operational snapshot. Each batch retains the original DMV's population.
use super::{queues::QueueSample, storage::OperationalRows};
use crate::{
    catalog::database_properties::DatabasePropertiesObservation,
    cleanup::capture::CleanupRow,
    dataset::LocalResourceRead,
    request_work::compiler::GatewaySample,
    resources::{
        instance::MssqlInstanceResourceObservation, log_rates::ConfiguredLogRateLimits,
        pool::MssqlPoolCurrentAuthority, processor::Topology,
    },
};
use culprit_model::{
    SourceFailure, StateSourceCoverage,
    coverage::{SourcePart, UnreadCount},
    native_counters::NativeCounterSet,
    resources::FileIoCounters,
};
use culprit_protocol::NativeReadContext;

pub mod points;

pub enum OperationalPopulation {
    Storage(Box<OperationalRows>),
    Files(Vec<FileIoCounters>),
    Counters(Vec<NativeCounterSet>),
    Queue(QueueSample),
    Cleanup(Box<CleanupRow>),
    Topology(Box<Topology>),
    Gateways(Vec<GatewaySample>),
    InstanceResources(Box<MssqlInstanceResourceObservation>),
    DatabaseProperties(Box<DatabasePropertiesObservation>),
    ConfiguredLogRates(Box<ConfiguredLogRateLimits>),
}
impl OperationalPopulation {
    pub fn unread_counts(&self) -> &[UnreadCount] {
        match self {
            Self::Storage(rows) => rows.unread_counts(),
            _ => &[],
        }
    }
    pub fn record_count(&self) -> usize {
        match self {
            Self::Storage(rows) => rows.row_count(),
            Self::Files(rows) => rows.len(),
            Self::Counters(rows) => rows.len(),
            Self::Gateways(rows) => rows.len(),
            Self::Topology(row) => row.record_count(),
            Self::Queue(_)
            | Self::Cleanup(_)
            | Self::InstanceResources(_)
            | Self::DatabaseProperties(_)
            | Self::ConfiguredLogRates(_) => 1,
        }
    }
}
pub struct OperationalBatch {
    pub source: &'static str,
    pub population: OperationalPopulation,
    /// What the rows lack. A part that is missing always has a reason, here or as the failure.
    pub part: Option<SourcePart>,
    pub failure: Option<SourceFailure>,
}
impl OperationalBatch {
    /// Recheck fallible native keys and source semantics before a family spends more of the caller's budget.
    pub fn validate(&self) -> culprit_model::Result<()> {
        use crate::resources::counter_samples::CounterReadBinding;
        use culprit_model::ids::valid_evidence_key;
        match &self.population {
            OperationalPopulation::Counters(rows) => {
                for row in rows {
                    let key = row.key()?;
                    if !valid_evidence_key(&key) || CounterReadBinding::from_source(row, self.source).is_none() {
                        return Err(culprit_protocol::CollectionStop::InvalidPage.error());
                    }
                }
            }
            OperationalPopulation::Storage(rows) => {
                rows.require_source(self.source)?;
                let spaces = match rows.as_ref() {
                    OperationalRows::Files { spaces, files, .. } => {
                        for file in files {
                            file.key()?;
                        }
                        spaces
                    }
                    OperationalRows::Spaces(spaces) => spaces,
                    OperationalRows::Sequences { .. } => return Ok(()),
                    OperationalRows::SuspectPages(_) => return Err(crate::row::invalid_data()),
                };
                if !spaces.iter().all(|row| {
                    valid_evidence_key(&row.key) && row.space.is_valid() && row.space.matches_sample_source(self.source)
                }) {
                    return Err(crate::row::invalid_data());
                }
            }
            OperationalPopulation::InstanceResources(row) => {
                row.key()?;
            }
            OperationalPopulation::DatabaseProperties(row) => {
                row.key()?;
            }
            OperationalPopulation::ConfiguredLogRates(row) => {
                row.key()?;
            }
            OperationalPopulation::Topology(row) => {
                if let Some(cpu) = row.cpu_counters() {
                    cpu.key()?;
                }
            }
            OperationalPopulation::Files(_)
            | OperationalPopulation::Queue(_)
            | OperationalPopulation::Gateways(_)
            | OperationalPopulation::Cleanup(_) => {}
        }
        Ok(())
    }
    pub fn new(source: &'static str, population: OperationalPopulation, part: Option<SourcePart>) -> Self {
        Self { source, population, part, failure: None }
    }
    /// The server has `of` of them. Without more than this batch brings, no row is missing.
    pub fn among(mut self, of: u64) -> Self {
        let read = self.population.record_count() as u64;
        self.part = (of > read).then_some(SourcePart::FirstRows { of: Some(of) }).or(self.part);
        self
    }
}
const SHARED_OPERATIONAL_CAPTURE_SOURCE: &str = "shared-operational-state";
const OPERATIONAL_CAPTURE_SOURCE: &str = "operational-state";

pub struct OperationalFrame {
    pub context: NativeReadContext,
    pub pool: Option<MssqlPoolCurrentAuthority>,
    /// The process of the elastic pool that answered for this database, as the pool's own frame names it.
    pub shared_with: Option<culprit_protocol::SourcePartition>,
    pub batches: Vec<OperationalBatch>,
    pub sources: Vec<StateSourceCoverage>,
}

impl OperationalFrame {
    pub fn capture_source(&self) -> &'static str {
        if self.pool.is_some() {
            crate::resources::pool::MSSQL_POOL_OPERATIONAL_SOURCE
        } else if matches!(self.context.target, culprit_protocol::CollectionTarget::Shared(_)) {
            SHARED_OPERATIONAL_CAPTURE_SOURCE
        } else {
            OPERATIONAL_CAPTURE_SOURCE
        }
    }

    /// Only the counters of one database on one known server have a role. A server or a pool has none of its own.
    pub fn local_database_writable(&self) -> Option<bool> {
        let NativeReadContext { target, partition, database_writable, .. } = &self.context;
        database_writable.filter(|_| LocalResourceRead::Measurement.accepts_partition(target, partition))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::pool::{MSSQL_POOL_OPERATIONAL_SOURCE, MssqlPoolCurrentAuthority, MssqlPoolCurrentPoint};
    use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    use culprit_protocol::{CollectionTarget, SourcePartition};

    fn frame(target: CollectionTarget, pool: Option<MssqlPoolCurrentAuthority>) -> OperationalFrame {
        OperationalFrame {
            context: NativeReadContext {
                target,
                partition: SourcePartition::Target,
                database_writable: Some(true),
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
            },
            pool,
            shared_with: None,
            batches: Vec::new(),
            sources: Vec::new(),
        }
    }

    /// Whoever sees a cut list has to learn how long it is. And one that is whole keeps what else its read says.
    #[test]
    fn a_list_says_how_many_it_left_out_and_only_then() {
        let hidden = Some(SourcePart::Because(culprit_model::coverage::WhyPartial::UnknownDatabase));
        let among = |of| OperationalBatch::new("files", OperationalPopulation::Files(vec![]), hidden.clone()).among(of);
        assert_eq!(among(0).part, hidden);
        assert_eq!(among(1).part, Some(SourcePart::FirstRows { of: Some(1) }));
    }

    #[test]
    fn capture_source_distinguishes_pool_shared_and_database_operational_frames() {
        let database: CollectionTarget = DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into();
        let shared = CollectionTarget::Shared(SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("ns"),
            native: NativeIdentity::new("inst"),
        });
        let pool_id = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("srv").qualified("kind", "azure-sql-logical-server"),
            native: NativeIdentity::new("pool-1"),
        };
        let point = MssqlPoolCurrentPoint {
            pool: pool_id.clone(),
            member: NativeIdentity::new("srv"),
            database_id: 7,
            database_name: "shop".into(),
            engine_edition: 5,
            native_tier: Some("General Purpose".into()),
            server_performance_state: Some(true),
            database_writable: true,
            observed_at: "2026-01-01T00:00:00Z".into(),
        };
        let authority = MssqlPoolCurrentAuthority { before: point.clone(), after: point, native: None, process: None };

        assert_eq!(frame(database, None).capture_source(), OPERATIONAL_CAPTURE_SOURCE);
        assert_eq!(frame(shared.clone(), None).capture_source(), SHARED_OPERATIONAL_CAPTURE_SOURCE);
        assert_eq!(
            frame(CollectionTarget::Shared(pool_id), Some(authority)).capture_source(),
            MSSQL_POOL_OPERATIONAL_SOURCE
        );
    }

    #[test]
    fn only_the_counters_of_a_database_on_a_known_server_have_a_role() {
        let instance = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("ns"),
            native: NativeIdentity::new("inst"),
        };
        let database: CollectionTarget = DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into();
        let on = |member: Option<&SharedResourceIdentity>| SourcePartition::InstanceLocal {
            member: member.cloned(),
            epoch: Some(culprit_model::plan::digest(b"start")),
        };
        for writable in [Some(true), Some(false), None] {
            let role = |target: &CollectionTarget, partition| {
                let mut frame = frame(target.clone(), None);
                (frame.context.partition, frame.context.database_writable) = (partition, writable);
                frame.local_database_writable()
            };
            assert_eq!(role(&database, on(Some(&instance))), writable);
            assert_eq!(role(&database, on(None)), None);
            assert_eq!(role(&database, SourcePartition::Target), None);
            assert_eq!(role(&CollectionTarget::Shared(instance.clone()), on(Some(&instance))), None);
        }
    }
}

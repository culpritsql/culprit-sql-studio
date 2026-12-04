use super::*;
impl ClickHouseObservation {
    pub fn identity(&self) -> NativeIdentity {
        match self {
            Self::WorkerPoolWindow(row) => NativeIdentity::new("clickhouse-worker-pool-window-v1")
                .qualified("node", &row.node)
                .qualified("until", row.until_minute.to_string()),
            Self::NodePressure(row) => NativeIdentity::new("clickhouse-node-pressure-v1")
                .qualified("node", &row.node)
                .qualified("metric", row.metric.key())
                .qualified("first_minute", row.first_minute.to_string()),
            Self::NodeMinute(row) => NativeIdentity::new("clickhouse-node-minutes-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("minute", row.minute.to_string()),
            Self::ActivityMinute(row) => NativeIdentity::new("clickhouse-activity-minutes-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("minute", row.minute.to_string()),
            Self::DiskSpace(row) => NativeIdentity::new("clickhouse-disk-space-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("disk", &row.disk)
                .qualified("at", row.observed_us.to_string()),
            Self::PartsMinute(row) => NativeIdentity::new("clickhouse-part-minutes-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("table", &row.table)
                .qualified("minute", row.minute.to_string()),
            Self::QueryFamily(row) => NativeIdentity::new("clickhouse-family-window-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("family", &row.family)
                .qualified("from", &row.from)
                .qualified("until", &row.until),
            Self::Execution(row) => row.focus.identity(),
            Self::ExecutionPressure(row) => row.request.identity().qualified("profile_event", row.event.native_name()),
            Self::DistributedRegression(row) => NativeIdentity::new("clickhouse-distributed-regression-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("family", &row.family)
                .qualified("until", row.until_us.to_string()),
            Self::ViewEvent(row) => NativeIdentity::new("clickhouse-view-event-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("table", &row.view_name)
                .qualified("initial_query_id", &row.initial_query_id)
                .qualified("ended_us", row.ended_us.to_string()),
            Self::QuerySample(row) => NativeIdentity::new("clickhouse-query-sample-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("query_id", &row.query_id)
                .qualified("sampled_us", row.sampled_us.to_string()),
            Self::WorkerExecution(row) => NativeIdentity::new("clickhouse-worker-execution-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("query_id", &row.query_id)
                .qualified("started_us", row.started_us.to_string())
                .qualified("ended_us", row.ended_us.to_string()),
            Self::PlanComparison(row) => NativeIdentity::new("clickhouse-recorded-plan-comparison-v1")
                .qualified("node", &row.recent.node)
                .qualified("database", &row.recent.database)
                .qualified("recent_id", &row.recent.query_id)
                .qualified("recent_start", row.recent.started_us.to_string())
                .qualified("recent_end", row.recent.ended_us.to_string())
                .qualified("earlier_id", &row.earlier.query_id)
                .qualified("earlier_start", row.earlier.started_us.to_string())
                .qualified("earlier_end", row.earlier.ended_us.to_string()),
            Self::PartRetention(row) => NativeIdentity::new("clickhouse-part-retention-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("table", &row.table)
                .qualified("part", &row.part_name)
                .qualified("at", row.observed_us.to_string()),
            Self::PartEvent(row) => NativeIdentity::new("clickhouse-part-event-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("table", &row.table)
                .qualified("part", &row.part_name)
                .qualified("event", &row.event)
                .qualified("at", row.occurred_us.to_string()),
            Self::Failure(row) => NativeIdentity::new("clickhouse-failure-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("query_id", &row.query_id)
                .qualified("started_us", row.started_us.to_string())
                .qualified("ended_us", row.ended_us.to_string()),
            Self::Parts(row) => NativeIdentity::new("clickhouse-parts-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("table", &row.table)
                .qualified("partition_id", &row.partition_id),
            Self::Merge(row) => NativeIdentity::new("clickhouse-merge-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("table", &row.table)
                .qualified("result_part_name", &row.result_part_name),
            Self::Mutation(row) => NativeIdentity::new("clickhouse-mutation-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("table", &row.table)
                .qualified("mutation_id", &row.mutation_id),
            Self::Replica(row) => NativeIdentity::new("clickhouse-replica-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("table", &row.table)
                .qualified("replica_name", &row.replica_name),
            Self::ReplicationTask(row) => NativeIdentity::new("clickhouse-replicationtask-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("table", &row.table)
                .qualified("replica_name", &row.replica_name)
                .qualified("node_name", &row.node_name),
            Self::DistributedQueue(row) => NativeIdentity::new("clickhouse-distribution-queue-v1")
                .qualified("node", &row.node)
                .qualified("database", &row.database)
                .qualified("table", &row.table)
                .qualified("queue", &row.queue_id),
            Self::AsyncInsert(row) => {
                let queued = NativeIdentity::new("clickhouse-asyncinsert-v1")
                    .qualified("node", &row.node)
                    .qualified("database", &row.database)
                    .qualified("table", &row.table)
                    .qualified("query_id", &row.query_id)
                    .qualified("queued_us", row.queued_us.to_string());
                match &row.flush_query_id {
                    Some(id) => queued.qualified("flush_query_id", id),
                    None => queued,
                }
            }
        }
    }
    pub fn is_valid(&self) -> bool {
        self.identity().is_valid()
            && match self {
                Self::NodePressure(row) => row.is_valid(),
                Self::WorkerPoolWindow(row) => row.is_valid(),
                Self::NodeMinute(row) => closed_minute(row.minute) && row.is_valid(),
                Self::ActivityMinute(row) => closed_minute(row.minute),
                Self::PartsMinute(row) => {
                    closed_minute(row.minute)
                        && valid_key(&row.table)
                        && row.new_parts.saturating_add(row.merged_parts) > 0
                }
                Self::DiskSpace(row) => {
                    row.observed_us > 0 && row.total_bytes > 0 && row.available_bytes <= row.total_bytes
                }
                Self::QueryFamily(row) => {
                    row.sample.is_valid()
                        && row.resources.as_ref().is_none_or(|r| r.fits(row))
                        && row.population.executions >= row.executions
                        && row.population.elapsed_ms >= row.elapsed_ms
                        && row.population.families > 0
                        && row.population.executions >= row.population.families
                        && row.max_ms <= row.elapsed_ms
                        && DateTime::parse_from_rfc3339(&row.first_seen)
                            .is_ok_and(|a| DateTime::parse_from_rfc3339(&row.last_seen).is_ok_and(|b| a <= b))
                        && row.executions > 0
                        && row.failures <= row.executions
                        && row.family.parse::<u64>().is_ok()
                        && ObservationBounds::new(&row.from, &row.until).is_some()
                }
                Self::PlanComparison(row) => row.is_valid(),
                Self::PartRetention(row) => {
                    valid_key(&row.part_name)
                        && valid_key(&row.removal_state)
                        && row.attempted_s > 0
                        && i64::from(row.attempted_s) <= row.observed_us.div_euclid(1_000_000)
                }
                Self::PartEvent(row) => row.occurred_us > 0 && valid_key(&row.event),
                Self::DistributedRegression(row) => row.is_valid(),
                Self::ExecutionPressure(row) => row.is_valid(),
                Self::Execution(row) => row.is_valid(),
                Self::ViewEvent(row) => row.is_valid(),
                Self::QuerySample(row) => row.sampled_us > 0 && row.peak_memory_usage >= row.memory_usage,
                Self::WorkerExecution(row) => {
                    valid_key(&row.initial_query_id)
                        && row.initial_started_us > 0
                        && row.started_us > 0
                        && row.ended_us >= row.started_us
                }
                Self::Failure(row) => {
                    valid_profile(&row.profile)
                        && row.ended_us >= row.started_us
                        && row.started_us > 0
                        && row.exception_code > 0
                        && matches!(row.outcome.as_str(), "ExceptionWhileProcessing" | "ExceptionBeforeStart")
                        && row.family.parse::<u64>().is_ok()
                        && row.tables.len() <= 32
                        && row.total_tables >= row.tables.len() as u64
                        && valid_key(&row.exception_name)
                        && row.tables.iter().all(|t| valid_key(t))
                }
                Self::Merge(row) => {
                    row.elapsed.is_finite()
                        && row.elapsed >= 0.0
                        && (0.0..=1.0).contains(&row.progress)
                        && row.is_mutation <= 1
                }
                Self::Replica(row) => row.is_readonly <= 1 && row.is_session_expired <= 1,
                Self::ReplicationTask(row) => row.has_exception <= 1 && valid_key(&row.task_type),
                Self::DistributedQueue(row) => {
                    row.is_blocked <= 1
                        && row.queue_id.len() == 64
                        && row.queue_id.bytes().all(|b| b.is_ascii_hexdigit())
                }
                Self::AsyncInsert(row) => valid_key(&row.status) && row.queued_us > 0,
                Self::Parts(row) => row.active_parts > 0,
                Self::Mutation(row) => row.created_seconds > 0,
            }
    }
}
impl ClickHouseObservation {
    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        if source.source == CLICKHOUSE_NODE_SOURCE {
            let CollectionTarget::Shared(owner) = &source.target else {
                return false;
            };
            let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &source.observation
            else {
                return false;
            };
            if owner.engine != crate::engine_ids::CLICKHOUSE
                || owner.kind != SharedResourceKind::Node
                || !matches!(&source.partition, SourcePartition::InstanceLocal {member:Some(member),epoch:Some(_)} if member==owner)
                || header.dataset != SnapshotDataset::Operational
                || !self.is_valid()
            {
                return false;
            }
            let (node, valid_clock) = match self {
                Self::WorkerPoolWindow(row) => (&row.node, row.fits_capture(header)),
                Self::NodePressure(row) => (&row.node, row.fits_capture(header)),
                Self::NodeMinute(row) => (&row.node, minute_precedes_capture(row.minute, header)),
                _ => return false,
            };
            return valid_clock && owner.native.qualifiers.get("node") == Some(node);
        }
        let CollectionTarget::Database(target) = &source.target else {
            return false;
        };
        let crate::DatabaseLocation::Server { instance: Some(node), .. } = &target.location else {
            return false;
        };
        let id = self.identity();
        target.engine == crate::engine_ids::CLICKHOUSE
            && is_clickhouse_operational_source(&source.source)
            && source.partition == SourcePartition::Target
            && source.observation.snapshot().is_some_and(|s| s.dataset == SnapshotDataset::Operational)
            && id.qualifiers.get("node") == Some(node)
            && id.qualifiers.get("database") == Some(&target.database)
            && match (&source.observation, self) {
                (
                    SourceObservation::Snapshot {
                        header: None,
                        scope:
                            Some(crate::facts::EngineFact::Clickhouse(
                                crate::facts::ClickhouseFact::ClickHouseInvestigationScope { focus, .. },
                            )),
                        ..
                    },
                    Self::Execution(row),
                ) => &focus.target == target && focus.request == row.focus,
                (
                    SourceObservation::Snapshot {
                        header: None,
                        scope:
                            Some(crate::facts::EngineFact::Clickhouse(
                                crate::facts::ClickhouseFact::ClickHouseInvestigationScope { focus, .. },
                            )),
                        ..
                    },
                    Self::PlanComparison(row),
                ) => {
                    &focus.target == target
                        && focus.request == row.recent
                        && focus.earlier_request.as_ref() == Some(&row.earlier)
                }
                (
                    SourceObservation::Snapshot {
                        snapshot,
                        header: None,
                        scope:
                            Some(crate::facts::EngineFact::Clickhouse(
                                crate::facts::ClickhouseFact::ClickHouseInvestigationScope { focus },
                            )),
                    },
                    Self::PartRetention(row),
                ) => {
                    &focus.target == target
                        && focus.table.as_ref() == Some(&row.table)
                        && row.observed_us >= focus.request.ended_us
                        && ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
                            .zip(DateTime::<Utc>::from_timestamp_micros(row.observed_us))
                            .is_some_and(|(bounds, at)| bounds.contains(&at.to_rfc3339()))
                }
                (
                    SourceObservation::Snapshot {
                        header: None,
                        scope:
                            Some(crate::facts::EngineFact::Clickhouse(
                                crate::facts::ClickhouseFact::ClickHouseInvestigationScope { focus, .. },
                            )),
                        ..
                    },
                    Self::PartEvent(row),
                ) => {
                    &focus.target == target
                        && focus.table.as_ref() == Some(&row.table)
                        && (focus.request.ended_us.saturating_sub(CLICKHOUSE_PART_CONTEXT_US)..=focus.request.ended_us)
                            .contains(&row.occurred_us)
                }
                (
                    SourceObservation::Snapshot {
                        header: None,
                        scope:
                            Some(crate::facts::EngineFact::Clickhouse(
                                crate::facts::ClickhouseFact::ClickHouseInvestigationScope { focus, .. },
                            )),
                        ..
                    },
                    Self::QuerySample(row),
                ) => {
                    &focus.target == target
                        && row.query_id == focus.request.query_id
                        && (focus.request.started_us..=focus.request.ended_us).contains(&row.sampled_us)
                }
                (
                    SourceObservation::Snapshot { header: None, scope: None, .. },
                    Self::Execution(_)
                    | Self::PartEvent(_)
                    | Self::PartRetention(_)
                    | Self::PlanComparison(_)
                    | Self::QuerySample(_),
                ) => false,
                (
                    SourceObservation::Snapshot { snapshot: header, header: None, scope: None },
                    Self::ExecutionPressure(row),
                ) => DateTime::parse_from_rfc3339(&header.observed_from).is_ok_and(|clock| {
                    let upper = clock.timestamp_micros();
                    let lower = upper.saturating_sub(CLICKHOUSE_PRESSURE_WINDOW_MINUTES * 60_000_000);
                    (lower..upper).contains(&row.request.ended_us)
                }),
                (
                    SourceObservation::Snapshot { snapshot: header, header: None, scope: None },
                    Self::DistributedRegression(row),
                ) => DateTime::parse_from_rfc3339(&header.observed_from)
                    .is_ok_and(|clock| clock.timestamp_micros() == row.until_us),
                (
                    SourceObservation::Snapshot { snapshot: header, header: None, scope: None },
                    Self::QueryFamily(family),
                ) => family.until == header.observed_from,
                (_, Self::NodePressure(_) | Self::WorkerPoolWindow(_)) => false,
                (
                    SourceObservation::Snapshot { snapshot: header, header: None, scope: None },
                    Self::NodeMinute(row),
                ) => minute_precedes_capture(row.minute, header),
                (
                    SourceObservation::Snapshot { snapshot: header, header: None, scope: None },
                    Self::ActivityMinute(row),
                ) => minute_precedes_capture(row.minute, header),
                (
                    SourceObservation::Snapshot { snapshot: header, header: None, scope: None },
                    Self::PartsMinute(row),
                ) => minute_precedes_capture(row.minute, header),
                (SourceObservation::Snapshot { snapshot: header, header: None, scope: None }, Self::DiskSpace(row)) => {
                    ObservationBounds::new(&header.observed_from, &header.observed_until)
                        .zip(DateTime::<Utc>::from_timestamp_micros(row.observed_us))
                        .is_some_and(|(bounds, at)| bounds.contains(&at.to_rfc3339()))
                }
                (SourceObservation::Snapshot { header: None, scope: None, .. }, _) => true,
                _ => false,
            }
    }
}

pub(super) fn valid_profile(profile: &std::collections::BTreeMap<String, u64>) -> bool {
    profile.keys().all(|name| clickhouse_profile_events().any(|allowed| allowed == name))
}

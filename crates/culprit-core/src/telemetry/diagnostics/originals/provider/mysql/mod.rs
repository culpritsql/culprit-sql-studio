//! MySQL and MariaDB provider incident classification and recovery checks.
use super::*;

use culprit_mysql_knowledge::incidents::{self as native, GaleraFailure, GroupMemberFailure};

pub(super) fn from_operational_record(
    family: ProviderIncidentSource,
    header: &CollectionDescription,
    row: &crate::Observation,
) -> Option<ProviderIncident> {
    match (family, &row.body) {
        (ProviderIncidentSource::MysqlAllocators, crate::ObservationBody::CatalogCounters(point))
            if row.source == native::ALLOCATOR_SOURCE && point.catalog.object_type == native::ALLOCATOR_OBJECT =>
        {
            allocation_capacity(header, row, point)
        }
        (
            ProviderIncidentSource::GaleraComponent,
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MariadbGalera(
                point,
            ))),
        ) if row.source == point.source()
            && row.key == point.key().ok()?
            && crate::telemetry::galera_point_fits_source(point, header) =>
        {
            Some(match native::galera_failure(point)? {
                GaleraFailure::NonPrimary => ProviderIncident::GaleraNonPrimary,
                GaleraFailure::Disconnected => ProviderIncident::GaleraDisconnected,
            })
        }
        (
            ProviderIncidentSource::GroupMembership,
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                crate::facts::MysqlFact::MysqlGroupReplication(point),
            )),
        ) if row.source == point.source()
            && row.key == point.key().ok()?
            && crate::telemetry::group_point_fits_source(point, header) =>
        {
            let MysqlGroupReplicationPoint::Member(member) = point.as_ref() else { return None };
            Some(match native::group_failure(member)? {
                GroupMemberFailure::Error => ProviderIncident::GroupMemberError { member: member.member_id.clone() },
                GroupMemberFailure::Unreachable => {
                    ProviderIncident::GroupMemberUnreachable { member: member.member_id.clone() }
                }
            })
        }
        _ => None,
    }
}

fn allocation_capacity(
    header: &CollectionDescription,
    row: &crate::Observation,
    point: &NativeCatalogCounters,
) -> Option<ProviderIncident> {
    let counter = point.counters.counters.iter().find(|value| {
        value.key == native::NEXT_VALUE
            && value.native_name == native::NEXT_VALUE
            && value.native_object == row.source
            && value.scope == point.counters.scope
            && value.nature == CounterNature::Gauge
            && value.unit == CounterUnit::Count
    })?;
    let sequence = native::allocator_capacity(
        &header.target.database()?.database,
        &point.catalog.identity,
        &point.catalog.properties,
        counter.value.integer()?,
    )?;
    let steps = super::sequences::capacity_steps(row, point, &sequence)?;
    Some(ProviderIncident::AutoIncrementBoundary {
        column: sequence.name,
        remaining_steps: std::num::NonZeroU16::new(steps),
    })
}

pub(super) fn observes_healthy_operational(
    family: ProviderIncidentSource,
    header: &CollectionDescription,
    row: &crate::Observation,
) -> bool {
    match (family, &row.body) {
        (
            ProviderIncidentSource::GaleraComponent,
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MariadbGalera(
                point,
            ))),
        ) => {
            row.source == point.source()
                && crate::telemetry::galera_point_fits_source(point, header)
                && native::galera_recovered(point)
        }
        (
            ProviderIncidentSource::GroupMembership,
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                crate::facts::MysqlFact::MysqlGroupReplication(point),
            )),
        ) => {
            row.source == point.source()
                && crate::telemetry::group_point_fits_source(point, header)
                && matches!(point.as_ref(), MysqlGroupReplicationPoint::Member(member) if native::group_recovered(member))
        }
        _ => false,
    }
}

pub(super) fn classify_engine_snapshot(source: &CollectionDescription) -> Option<ProviderIncidentSource> {
    match &source.observation {
        SourceObservation::Snapshot {
            header: None,
            scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GaleraScope { .. })),
            ..
        } if galera_context(source).is_ok() => Some(ProviderIncidentSource::GaleraComponent),
        SourceObservation::Snapshot {
            header: None,
            scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GroupReplicationScope { .. })),
            ..
        } if group_replication_context(source).is_ok() => Some(ProviderIncidentSource::GroupMembership),
        _ => None,
    }
}

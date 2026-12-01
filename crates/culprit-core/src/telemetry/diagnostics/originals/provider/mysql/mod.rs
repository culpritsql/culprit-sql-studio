//! MySQL and MariaDB provider incident classification and recovery checks.
use super::*;

pub(super) const ENGINE: Engine = Engine::Mysql;

pub(super) fn from_operational_record(
    family: ProviderIncidentSource,
    header: &CollectionDescription,
    row: &crate::Observation,
) -> Option<ProviderIncident> {
    match (family, &row.body) {
        (
            ProviderIncidentSource::GaleraComponent,
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MariadbGalera(
                point,
            ))),
        ) if row.source == point.source() && row.key == point.key().ok()? && point.fits_source(header) => {
            let status = point.component_status.as_deref()?;
            if status.eq_ignore_ascii_case("non-primary") {
                Some(ProviderIncident::GaleraNonPrimary)
            } else if status.eq_ignore_ascii_case("disconnected") && point.connected == Some(false) {
                Some(ProviderIncident::GaleraDisconnected)
            } else {
                None
            }
        }
        (
            ProviderIncidentSource::GroupMembership,
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                crate::facts::MysqlFact::MysqlGroupReplication(point),
            )),
        ) if row.source == point.source() && row.key == point.key().ok()? && point.fits_source(header) => {
            let MysqlGroupReplicationPoint::Member(member) = point.as_ref() else { return None };
            match member.state.as_str() {
                "ERROR" => Some(ProviderIncident::GroupMemberError { member: member.member_id.clone() }),
                "UNREACHABLE" => Some(ProviderIncident::GroupMemberUnreachable { member: member.member_id.clone() }),
                _ => None,
            }
        }
        _ => None,
    }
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
                && point.fits_source(header)
                && point.ready == Some(true)
                && point.connected == Some(true)
                && point.component_status.as_deref().is_some_and(|state| state.eq_ignore_ascii_case("Primary"))
        }
        (
            ProviderIncidentSource::GroupMembership,
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                crate::facts::MysqlFact::MysqlGroupReplication(point),
            )),
        ) => {
            row.source == point.source()
                && point.fits_source(header)
                && matches!(point.as_ref(), MysqlGroupReplicationPoint::Member(member) if member.state == "ONLINE")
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

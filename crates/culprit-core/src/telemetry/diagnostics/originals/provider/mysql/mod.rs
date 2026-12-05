//! MySQL and MariaDB provider incident classification and recovery checks.
use super::*;

pub(super) const ENGINE: EngineId = crate::engine_ids::MYSQL;

pub(super) fn from_operational_record(
    family: ProviderIncidentSource,
    header: &CollectionDescription,
    row: &crate::Observation,
) -> Option<ProviderIncident> {
    match (family, &row.body) {
        (ProviderIncidentSource::MysqlAllocators, crate::ObservationBody::CatalogCounters(point))
            if row.source == "information_schema.tables" && point.catalog.object_type == "auto-increment" =>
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
        ) if row.source == point.source()
            && row.key == point.key().ok()?
            && crate::telemetry::group_point_fits_source(point, header) =>
        {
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

fn allocation_capacity(
    header: &CollectionDescription,
    row: &crate::Observation,
    point: &NativeCatalogCounters,
) -> Option<ProviderIncident> {
    let identity = &point.catalog.identity;
    let properties = &point.catalog.properties;
    let name = properties.get("name")?;
    if identity.qualifiers.get("schema")? != &header.target.database()?.database
        || identity.id != serde_json::to_string(&[name]).ok()?
    {
        return None;
    }
    let counter = point.counters.counters.iter().find(|value| {
        value.key == "next_value"
            && value.native_name == "next_value"
            && value.native_object == row.source
            && value.scope == point.counters.scope
            && value.nature == CounterNature::Gauge
            && value.unit == CounterUnit::Count
    })?;
    let sequence = crate::catalog_projection::mysql_sequence_capacity(
        name.clone(),
        properties.get("table_name").cloned(),
        properties.get("column_type")?,
        counter.value.integer()?.to_string(),
        positive(properties.get("step")?)?.to_string(),
    )?;
    let steps = super::sequences::capacity_steps(row, point, &sequence)?;
    Some(ProviderIncident::AutoIncrementBoundary {
        column: sequence.name,
        remaining_steps: std::num::NonZeroU16::new(steps),
    })
}

pub(super) fn auto_increment_capacity_title(name: &str, remaining_steps: Option<std::num::NonZeroU16>) -> String {
    match remaining_steps {
        None => crate::t!("incident.native.auto.boundary", name = name),
        Some(steps) => crate::t!(
            "incident.native.auto.near_boundary",
            name = name,
            n = steps.get(),
            count = crate::format::digits(steps.to_string())
        ),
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
                && crate::telemetry::galera_point_fits_source(point, header)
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
                && crate::telemetry::group_point_fits_source(point, header)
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

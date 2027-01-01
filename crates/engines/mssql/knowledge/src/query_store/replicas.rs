//! Query Store replica metadata preserves roles and membership at their original observation boundary.
use super::population::Population;
use crate::{
    read_sources::query_store::QUERY_STORE,
    row::{NativeRow, integer, invalid_data, optional_text},
};
use culprit_model::{
    Error, ErrorCode, NativeIdentity, Result, UtcInstant,
    i18n::Message,
    t,
    workload::{MAX_RUNTIME_POPULATIONS, RuntimePopulation, RuntimePopulationCatalog, RuntimePopulationMembership},
};
use culprit_protocol::runtime_population::NativeRuntimePopulationCatalog;
use serde::Serialize;
use std::collections::BTreeSet;

pub const MAX_REPLICA_GROUP_ROWS: usize = 100;
pub const MAX_REPLICA_NAME_BYTES: usize = 4096;
/// The group of the primary. Microsoft's pages about `sys.query_store_plan_forcing_locations` and about Query Store for
/// secondary replicas say it in their queries: `CASE replica_group_id WHEN 1 THEN 'PRIMARY'`.
pub const PRIMARY: &str = "1";
const PRIMARY_ROLE: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct ReplicaGroup {
    pub replica_group_id: i64,
    pub role_type: u8,
    pub replica_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Catalog {
    groups: Vec<ReplicaGroup>,
}

impl Catalog {
    pub fn decode<'a>(rows: impl ExactSizeIterator<Item = &'a NativeRow>) -> Result<Self> {
        if !(1..=MAX_REPLICA_GROUP_ROWS).contains(&rows.len()) {
            return Err(invalid_data());
        }
        let mut groups = BTreeSet::new();
        for row in rows {
            let replica_group_id = integer(row, "replica_group_id")?;
            let role_type = crate::row::code(row, "role_type")?;
            let replica_name = optional_text(row, "replica_name")?;
            if replica_group_id < 0
                || replica_name.as_ref().is_some_and(|name| name.len() > MAX_REPLICA_NAME_BYTES)
                || !groups.insert(ReplicaGroup { replica_group_id, role_type, replica_name })
            {
                return Err(invalid_data());
            }
        }
        Ok(Self { groups: groups.into_iter().collect() })
    }

    pub fn ids(&self) -> Vec<String> {
        self.groups
            .iter()
            .map(|group| group.replica_group_id)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|id| id.to_string())
            .collect()
    }

    pub fn select(&self, requested: Option<&NativeIdentity>) -> Result<Population> {
        let ids = self.groups.iter().map(|group| group.replica_group_id).collect::<BTreeSet<_>>();
        let selected = match requested {
            Some(requested) => {
                let id = requested_group(requested)?;
                if !ids.contains(&id) {
                    return Err(Error::new(
                        ErrorCode::Unsupported,
                        t!("provider.mssql.query_store.population_missing"),
                    ));
                }
                id
            }
            None if ids.len() == 1 => *ids.first().ok_or_else(invalid_data)?,
            None => {
                return Err(Error::new(ErrorCode::Unsupported, t!("provider.mssql.query_store.population_required")));
            }
        };
        Ok(Population::ReplicaGroup(selected))
    }

    pub fn native_population_catalog(&self) -> Result<NativeRuntimePopulationCatalog> {
        let catalog = self.population_catalog()?;
        let mut native = native_catalog(&catalog)?;
        for population in &mut native.populations {
            let history = self
                .groups
                .iter()
                .filter(|group| group.replica_group_id.to_string() == population.identity.id)
                .collect::<Vec<_>>();
            population
                .native_properties
                .insert("role_history".into(), serde_json::to_string(&history).map_err(|_| invalid_data())?);
        }
        if native.is_valid() { Ok(native) } else { Err(invalid_data()) }
    }

    pub fn population_catalog(&self) -> Result<RuntimePopulationCatalog> {
        self.catalog_of(self.ids())
    }

    /// The listed groups that wrote rows. If none did, it's the group of the primary, because its work is what a question
    /// without a group means.
    pub fn catalog_of_writers(&self, writers: &BTreeSet<i64>) -> Result<RuntimePopulationCatalog> {
        let written = |id: &i64| writers.contains(id);
        let mut ids: BTreeSet<_> = self.groups.iter().map(|group| group.replica_group_id).filter(written).collect();
        if ids.is_empty() {
            let of_the_primary = |group: &&ReplicaGroup| group.role_type == PRIMARY_ROLE;
            ids = self.groups.iter().filter(of_the_primary).map(|group| group.replica_group_id).collect();
        }
        match ids.is_empty() {
            true => self.population_catalog(),
            false => self.catalog_of(ids.into_iter().map(|id| id.to_string()).collect()),
        }
    }

    fn catalog_of(&self, ids: Vec<String>) -> Result<RuntimePopulationCatalog> {
        let populations = ids
            .into_iter()
            .map(|id| {
                let groups =
                    self.groups.iter().filter(|group| group.replica_group_id.to_string() == id).collect::<Vec<_>>();
                RuntimePopulation {
                    identity: NativeIdentity::new(&id),
                    label: Message::list(groups.iter().map(|group| group.label()).collect()),
                }
            })
            .collect::<Vec<_>>();
        let catalog = RuntimePopulationCatalog {
            membership: RuntimePopulationMembership::NativeCatalog,
            source: QUERY_STORE.id.into(),
            partitioned: true,
            requires_selection: populations.len() > 1,
            populations,
        };
        if catalog.is_valid() { Ok(catalog) } else { Err(invalid_data()) }
    }
}

/// The group that every plan belongs to, if only one writes into this Query Store.
///
/// Microsoft's page about `sys.query_store_replicas` says that it has rows "when Query Store for readable secondaries is
/// enabled". That's off on SQL Server unless somebody enables it. So without a row, only the primary writes. Rows don't say
/// the opposite: SQL Server 2025 lists a group for each of the four roles, also for a database without any secondary.
pub fn only_group(known: Option<&Catalog>) -> Option<String> {
    let Some(known) = known else { return Some(PRIMARY.into()) };
    let mut ids = known.ids().into_iter();
    ids.next().filter(|_| ids.next().is_none())
}

/// Whether the primary alone writes, for a list of groups that comes from the rows of a window. A read takes it from there
/// only if `sys.query_store_replicas` has no row, see [`only_group`].
pub fn is_of_the_primary_alone(catalog: &RuntimePopulationCatalog) -> bool {
    let [only] = catalog.populations.as_slice() else { return false };
    matches!(catalog.membership, RuntimePopulationMembership::ObservedWindow { .. })
        && only.identity == NativeIdentity::new(PRIMARY)
}

pub fn requested_group(requested: &NativeIdentity) -> Result<i64> {
    requested
        .id
        .parse::<i64>()
        .ok()
        .filter(|id| *id >= 0 && NativeIdentity::new(id.to_string()) == *requested)
        .ok_or_else(|| Error::invalid(t!("provider.mssql.query_store.population_invalid")))
}

impl ReplicaGroup {
    fn label(&self) -> Message {
        let role = match self.role_type {
            PRIMARY_ROLE => culprit_model::message!("provider.mssql.query_store.role.primary"),
            2 => culprit_model::message!("provider.mssql.query_store.role.secondary"),
            3 => culprit_model::message!("provider.mssql.query_store.role.geo_primary"),
            4 => culprit_model::message!("provider.mssql.query_store.role.geo_secondary"),
            _ => culprit_model::message!("provider.mssql.query_store.role.native", role = self.role_type.to_string()),
        };
        match &self.replica_name {
            Some(name) => culprit_model::message!(
                "provider.mssql.query_store.population_named",
                group = self.replica_group_id.to_string(),
                name = name,
                role = role
            ),
            None => culprit_model::message!(
                "provider.mssql.query_store.population_group",
                group = self.replica_group_id.to_string(),
                role = role
            ),
        }
    }
}

/// A runtime summary supplies positive group membership only. Roles and replica names require native metadata.
pub fn observed_catalog(
    populations: impl Iterator<Item = Population>,
    from: &str,
    until: &str,
) -> Result<RuntimePopulationCatalog> {
    let mut ids = BTreeSet::new();
    for population in populations {
        let Population::ReplicaGroup(id) = population else { return Err(invalid_data()) };
        if id < 0 {
            return Err(invalid_data());
        }
        ids.insert(id);
        if ids.len() > MAX_RUNTIME_POPULATIONS {
            return Err(invalid_data());
        }
    }
    if ids.is_empty() {
        return Err(Error::new(ErrorCode::Unsupported, t!("provider.mssql.query_store.population_unobserved")));
    }
    let catalog = RuntimePopulationCatalog {
        source: QUERY_STORE.id.into(),
        membership: RuntimePopulationMembership::ObservedWindow {
            from: UtcInstant::parse(from)?,
            until: UtcInstant::parse(until)?,
        },
        partitioned: true,
        requires_selection: ids.len() > 1,
        populations: ids
            .into_iter()
            .map(|id| RuntimePopulation {
                identity: NativeIdentity::new(id.to_string()),
                label: culprit_model::message!(
                    "provider.mssql.query_store.population_observed",
                    group = id.to_string()
                ),
            })
            .collect(),
    };
    if catalog.is_valid() { Ok(catalog) } else { Err(invalid_data()) }
}

/// Retain the source's native replica group ID without inferring role or member identity.
pub fn native_catalog(catalog: &RuntimePopulationCatalog) -> Result<NativeRuntimePopulationCatalog> {
    let properties = catalog
        .populations
        .iter()
        .enumerate()
        .map(|(index, population)| (index, [("replica_group_id".into(), population.identity.id.clone())].into()))
        .collect();
    NativeRuntimePopulationCatalog::from_catalog(catalog, &properties)
}

pub fn unpartitioned_catalog() -> RuntimePopulationCatalog {
    RuntimePopulationCatalog {
        membership: RuntimePopulationMembership::NativeCatalog,
        source: QUERY_STORE.id.into(),
        partitioned: false,
        requires_selection: false,
        populations: Vec::new(),
    }
}

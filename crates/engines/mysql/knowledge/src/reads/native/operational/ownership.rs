//! Bind original counters to the same native source and scope on live pages and retained reads.
use super::Kind;
use crate::{
    operations::{self, INNODB_HISTORY_LENGTH, INNODB_PURGE_LIMIT, PURGE_LIMIT_OBJECT},
    paged_capture::MysqlSnapshotKind,
    reads::capture::paged::Recipe,
};
use culprit_model::native_counters::{NativeCounterSample, NativeCounterSet};
use culprit_protocol::{CollectionTarget, DatasetFields, TelemetryCollection};

pub fn claims_mysql_counter_set(set: &NativeCounterSet, source: &str) -> bool {
    Kind::from_source(source).is_some()
        || source == crate::thread_pool::MARIADB_THREAD_POOL_GROUPS
        || set.counters.iter().any(|counter| Kind::from_source(&counter.native_object).is_some())
}

/// Preserve independent provider sources, but reject native readings relabeled as another source.
pub fn counter_set_fits<D>(
    target: &CollectionTarget,
    collection: TelemetryCollection<DatasetFields<D>>,
    source: &str,
    set: &NativeCounterSet,
) -> bool {
    let Some(kind) = Kind::from_source(source) else {
        return target.engine() != crate::ID
            || !set.counters.iter().any(|counter| Kind::from_source(&counter.native_object).is_some());
    };
    target.engine() == crate::ID
        && kind.matches_collection(collection)
        && kind.owns(set, target.database().map(|db| db.database.as_str()))
}

fn counters_of(read: MysqlSnapshotKind) -> impl Iterator<Item = Kind> {
    read.recipes().iter().filter_map(|recipe| if let Recipe::Operational(kind) = recipe { Some(*kind) } else { None })
}

impl Kind {
    fn from_source(source: &str) -> Option<Self> {
        let mut all = counters_of(MysqlSnapshotKind::Operational).chain(counters_of(MysqlSnapshotKind::Cleanup));
        all.find(|kind| kind.source() == source)
    }

    fn matches_collection<D>(self, collection: TelemetryCollection<DatasetFields<D>>) -> bool {
        let read = match collection {
            TelemetryCollection::Snapshot(DatasetFields::Cleanup) => MysqlSnapshotKind::Cleanup,
            TelemetryCollection::Snapshot(DatasetFields::Operational) => MysqlSnapshotKind::Operational,
            _ => return false,
        };
        counters_of(read).any(|kind| kind == self)
    }

    pub(crate) fn owns(self, set: &NativeCounterSet, database: Option<&str>) -> bool {
        if self.measurement_scope() != set.scope {
            return false;
        }
        let schema = set.identity.qualifiers.get("schema");
        match (self.database_scoped(), schema, database) {
            (true, Some(schema), Some(name)) if schema == name => {}
            (false, None, _) => {}
            _ => return false,
        }
        if set.counters.is_empty() {
            return self.has_unmeasured_identity(set);
        }
        let source = self.source();
        set.counters.iter().any(|counter| counter.native_object == source)
            && set.counters.iter().all(|counter| {
                counter.native_object == source || (self == Self::InnoDb && is_purge_limit(set, counter))
            })
    }

    fn has_unmeasured_identity(self, set: &NativeCounterSet) -> bool {
        match self {
            Self::InnoDb => set.properties.get("enabled").is_some_and(|enabled| enabled == "0"),
            Self::Status => {
                set.properties.contains_key("counter_member")
                    && operations::status_spec(&set.identity.id).is_some_and(operations::Status::records_member)
            }
            _ => false,
        }
    }
}

fn is_purge_limit(set: &NativeCounterSet, counter: &NativeCounterSample) -> bool {
    set.identity.id == INNODB_HISTORY_LENGTH
        && counter.native_object == PURGE_LIMIT_OBJECT
        && counter.key == INNODB_PURGE_LIMIT
        && counter.native_name == INNODB_PURGE_LIMIT
}

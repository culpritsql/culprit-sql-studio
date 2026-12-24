//! Numeric SQL Server object generations and exact local ticks establish catalog agreement;
//! display names never repair a generation or parent mismatch.
use std::collections::{BTreeMap, BTreeSet};

use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::DatasetFields;

use crate::catalog::{
    check_constraints::MssqlCheckConstraint,
    columns::MssqlColumnDefinition,
    foreign_keys::MssqlForeignKey,
    indexes::{MssqlIndexParentKind, MssqlIndexSnapshot},
    objects::MssqlCatalogObject,
    partitions::MssqlPartitionBoundary,
    statistics::MssqlStatisticsSnapshot,
    tables::MssqlTableSnapshot,
    triggers::MssqlDmlTrigger,
};
use crate::facts::MssqlFact;

type ObjectId = (u32, u32);

struct Subject<'a> {
    identity: &'a MssqlObjectIdentity,
    schema: &'a str,
    name: &'a str,
    modified: Option<&'a str>,
    native_type: &'a str,
}

#[derive(PartialEq, Eq)]
struct Parent<'a> {
    id: Option<u32>,
    schema: Option<&'a str>,
    name: Option<&'a str>,
}

pub(super) use culprit_model::time::parse_local_time as local_timestamp;

/// Cross-dataset coherence tracker for retained SQL Server catalog objects and columns.
#[derive(Default)]
struct MssqlCatalogSubjects<'a> {
    objects: BTreeMap<ObjectId, Subject<'a>>,
    names: BTreeMap<(String, String), ObjectId>,
    tables: BTreeSet<ObjectId>,
    columns: BTreeMap<(u32, u32, u32), &'a str>,
    parents: BTreeMap<ObjectId, Parent<'a>>,
    databases: BTreeSet<u32>,
}

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    /// An admitted empty table or column dataset is still authoritative. A missing
    /// dataset cannot establish that an observed reference is absent.
    pub fn coherent_catalog<'a, D>(
        datasets: impl IntoIterator<Item = DatasetFields<D>>,
        mut rows: impl Iterator<Item = &'a Self> + Clone,
    ) -> bool
    where
        Self: 'a,
    {
        let mut have_tables = false;
        let mut have_columns = false;
        for dataset in datasets {
            match dataset {
                DatasetFields::Tables => have_tables = true,
                DatasetFields::Columns => have_columns = true,
                _ => {}
            }
        }
        let mut subjects = MssqlCatalogSubjects::default();
        for row in rows.clone() {
            let coherent = match row {
                Self::MssqlTable(value) => subjects.observe_table(value),
                Self::MssqlIndex(value) => subjects.observe_index(value),
                Self::MssqlStatistics(value) => subjects.observe_statistics(value),
                Self::MssqlColumn(value) => subjects.observe_column(value),
                Self::MssqlForeignKey(value) => subjects.observe_foreign_key(value),
                Self::MssqlCheckConstraint(value) => subjects.observe_check_constraint(value),
                Self::MssqlDmlTrigger(value) => subjects.observe_trigger(value),
                Self::MssqlObject(value) => subjects.observe_object(value),
                Self::MssqlPartitionBoundary(value) => subjects.observe_partition_boundary(value),
                _ => true,
            };
            if !coherent {
                return false;
            }
        }
        subjects.tables_and_database_coherent(have_tables)
            && (!have_columns
                || rows.all(|row| match row {
                    Self::MssqlIndex(index) => subjects.columns_match_index(index),
                    Self::MssqlForeignKey(key) => subjects.columns_match_foreign_key(key),
                    Self::MssqlCheckConstraint(check) => subjects.columns_match_check_constraint(check),
                    _ => true,
                }))
    }
}

impl<'a> MssqlCatalogSubjects<'a> {
    fn observe_table(&mut self, table: &'a MssqlTableSnapshot) -> bool {
        self.tables.insert((table.identity.database_id, table.identity.object_id))
            && self.insert(Subject {
                identity: &table.identity,
                schema: &table.schema,
                name: &table.name,
                modified: Some(&table.modified_without_offset),
                native_type: "U",
            })
    }

    fn observe_index(&mut self, index: &'a MssqlIndexSnapshot) -> bool {
        self.insert(Subject {
            identity: &index.parent_object,
            schema: &index.parent_schema,
            name: &index.parent_name,
            modified: Some(&index.parent_modified_without_offset),
            native_type: match index.parent_kind {
                MssqlIndexParentKind::Table => "U",
                MssqlIndexParentKind::IndexedView => "V",
            },
        })
    }

    fn observe_statistics(&mut self, statistic: &'a MssqlStatisticsSnapshot) -> bool {
        self.insert(Subject {
            identity: &statistic.table,
            schema: &statistic.schema,
            name: &statistic.table_name,
            modified: None,
            native_type: "U",
        })
    }

    fn observe_column(&mut self, column: &'a MssqlColumnDefinition) -> bool {
        self.insert(Subject {
            identity: &column.table,
            schema: &column.schema,
            name: &column.table_name,
            modified: Some(&column.table_modified_without_offset),
            native_type: "U",
        }) && self
            .columns
            .insert((column.table.database_id, column.table.object_id, column.column_id), &column.name)
            .is_none()
    }

    fn observe_foreign_key(&mut self, key: &'a MssqlForeignKey) -> bool {
        self.insert(Subject {
            identity: &key.identity,
            schema: &key.schema,
            name: &key.name,
            modified: Some(&key.modified_without_offset),
            native_type: "F",
        }) && self.insert(Subject {
            identity: &key.parent,
            schema: &key.parent_schema,
            name: &key.parent_table,
            modified: None,
            native_type: "U",
        }) && self.insert(Subject {
            identity: &key.referenced,
            schema: &key.referenced_schema,
            name: &key.referenced_table,
            modified: None,
            native_type: "U",
        })
    }

    fn observe_check_constraint(&mut self, check: &'a MssqlCheckConstraint) -> bool {
        self.insert(Subject {
            identity: &check.identity,
            schema: &check.schema,
            name: &check.name,
            modified: Some(&check.modified_without_offset),
            native_type: "C",
        }) && self.insert(Subject {
            identity: &check.parent,
            schema: &check.parent_schema,
            name: &check.parent_table,
            modified: None,
            native_type: "U",
        })
    }

    fn observe_trigger(&mut self, trigger: &'a MssqlDmlTrigger) -> bool {
        self.insert(Subject {
            identity: &trigger.identity,
            schema: &trigger.schema,
            name: &trigger.name,
            modified: Some(&trigger.modified_without_offset),
            native_type: &trigger.native_type,
        }) && self.insert(Subject {
            identity: &trigger.parent,
            schema: &trigger.parent_schema,
            name: &trigger.parent_name,
            modified: None,
            native_type: &trigger.parent_type,
        }) && self.parent(
            &trigger.identity,
            Parent {
                id: Some(trigger.parent.object_id),
                schema: Some(&trigger.parent_schema),
                name: Some(&trigger.parent_name),
            },
        )
    }

    fn observe_object(&mut self, object: &'a MssqlCatalogObject) -> bool {
        self.insert(Subject {
            identity: &object.identity,
            schema: &object.schema,
            name: &object.name,
            modified: Some(&object.modified_without_offset),
            native_type: &object.native_type,
        }) && self.parent(
            &object.identity,
            Parent {
                id: object.parent_object_id,
                schema: object.parent_schema.as_deref(),
                name: object.parent_name.as_deref(),
            },
        )
    }

    fn observe_partition_boundary(&mut self, boundary: &'a MssqlPartitionBoundary) -> bool {
        self.insert(Subject {
            identity: &boundary.table,
            schema: &boundary.schema,
            name: &boundary.table_name,
            modified: None,
            native_type: "U",
        })
    }

    fn columns_match_index(&self, index: &MssqlIndexSnapshot) -> bool {
        index.parent_kind == MssqlIndexParentKind::IndexedView
            || index
                .columns
                .iter()
                .all(|column| self.column(&index.parent_object, column.column_id, Some(&column.name)))
    }

    fn columns_match_foreign_key(&self, key: &MssqlForeignKey) -> bool {
        key.columns.iter().all(|column| {
            self.column(&key.parent, column.parent_column_id, Some(&column.parent_column))
                && self.column(&key.referenced, column.referenced_column_id, Some(&column.referenced_column))
        })
    }

    fn columns_match_check_constraint(&self, check: &MssqlCheckConstraint) -> bool {
        check.parent_column_id == 0 || self.column(&check.parent, check.parent_column_id, None)
    }

    /// Verify single-database membership and (when the Tables dataset is present) that every
    /// user-table (`"U"`) reference resolves to a recorded table row.
    fn tables_and_database_coherent(&self, have_tables: bool) -> bool {
        self.databases.len() <= 1
            && self.parents.iter().all(|(child, parent)| self.parent_matches(*child, parent))
            && (!have_tables
                || self.objects.iter().all(|(key, subject)| subject.native_type != "U" || self.tables.contains(key)))
    }

    // Object metadata can be the only read that includes a trigger. Its
    // recorded parent must still agree with any independently observed subject.
    fn parent_matches(&self, child: ObjectId, parent: &Parent<'_>) -> bool {
        let Some(id) = parent.id else { return true };
        if let Some(subject) = self.objects.get(&(child.0, id)) {
            let trigger = self.objects.get(&child).is_some_and(|object| matches!(object.native_type, "TR" | "TA"));
            return (!trigger || matches!(subject.native_type, "U" | "V"))
                && parent.schema.is_none_or(|schema| subject.schema == schema)
                && parent.name.is_none_or(|name| subject.name == name);
        }
        let (Some(schema), Some(name)) = (parent.schema, parent.name) else { return true };
        // An omitted parent is unknown. An exact label held by a different
        // recorded object contradicts the supplied numeric identity.
        self.names
            .get(&(schema.to_ascii_lowercase(), name.to_ascii_lowercase()))
            .and_then(|key| self.objects.get(key))
            .is_none_or(|subject| subject.schema != schema || subject.name != name)
    }

    fn insert(&mut self, subject: Subject<'a>) -> bool {
        let identity = subject.identity;
        let key = (identity.database_id, identity.object_id);
        self.databases.insert(identity.database_id);
        let name = (subject.schema.to_ascii_lowercase(), subject.name.to_ascii_lowercase());
        if self.names.insert(name, key).is_some_and(|known| known != key) {
            return false;
        }
        if let Some(existing) = self.objects.get_mut(&key) {
            if !same(existing, &subject) {
                return false;
            }
            // A weak parent/statistics reference must never erase a later observed modification witness.
            if existing.modified.is_none() {
                existing.modified = subject.modified;
            }
            true
        } else {
            self.objects.insert(key, subject);
            true
        }
    }

    fn parent(&mut self, identity: &MssqlObjectIdentity, parent: Parent<'a>) -> bool {
        let key = (identity.database_id, identity.object_id);
        if let Some(existing) = self.parents.get_mut(&key) {
            if existing.id != parent.id
                || existing.schema.zip(parent.schema).is_some_and(|(a, b)| a != b)
                || existing.name.zip(parent.name).is_some_and(|(a, b)| a != b)
            {
                return false;
            }
            existing.schema = existing.schema.or(parent.schema);
            existing.name = existing.name.or(parent.name);
            true
        } else {
            self.parents.insert(key, parent);
            true
        }
    }

    fn column(&self, parent: &MssqlObjectIdentity, id: u32, name: Option<&str>) -> bool {
        self.columns
            .get(&(parent.database_id, parent.object_id, id))
            .is_some_and(|known| name.is_none_or(|name| name == *known))
    }
}

fn same(left: &Subject<'_>, right: &Subject<'_>) -> bool {
    left.native_type == right.native_type
        && left.schema == right.schema
        && left.name == right.name
        && local_timestamp(&left.identity.created_without_offset)
            .zip(local_timestamp(&right.identity.created_without_offset))
            .is_some_and(|(a, b)| a == b)
        && match (left.modified, right.modified) {
            (Some(a), Some(b)) => local_timestamp(a).zip(local_timestamp(b)).is_some_and(|(a, b)| a == b),
            _ => true,
        }
}

#[cfg(test)]
mod tests {
    use super::{MssqlCatalogSubjects, Subject, local_timestamp};
    use crate::catalog::objects::MssqlCatalogObject;
    use culprit_mssql_portable::plan::MssqlObjectIdentity;

    #[test]
    fn trigger_metadata_cannot_contradict_its_recorded_parent_even_without_a_trigger_read() {
        let object = |object_id, name: &str, native_type: &str| MssqlCatalogObject {
            identity: MssqlObjectIdentity {
                database_id: 5,
                object_id,
                created_without_offset: "2026-10-01T10:00:00.000".into(),
            },
            schema: "dbo".into(),
            name: name.into(),
            native_type: native_type.into(),
            modified_without_offset: "2026-10-01T11:00:00.000".into(),
            parent_object_id: None,
            parent_schema: None,
            parent_name: None,
        };
        let trigger = MssqlCatalogObject {
            parent_object_id: Some(100),
            parent_schema: Some("dbo".into()),
            parent_name: Some("orders".into()),
            ..object(101, "audit_order", "TR")
        };
        let agrees = |trigger: &MssqlCatalogObject, parent: &MssqlCatalogObject| {
            assert!(trigger.is_valid() && parent.is_valid());
            let [forward, reverse] = [[trigger, parent], [parent, trigger]].map(|[first, second]| {
                let mut subjects = MssqlCatalogSubjects::default();
                subjects.observe_object(first)
                    && subjects.observe_object(second)
                    && subjects.tables_and_database_coherent(false)
            });
            assert_eq!(forward, reverse, "parent agreement must be independent of capture order");
            forward
        };
        let table = object(100, "orders", "U");
        assert!(agrees(&trigger, &table));
        assert!(agrees(&trigger, &object(100, "orders", "V")));
        assert!(agrees(&MssqlCatalogObject { parent_schema: None, parent_name: None, ..trigger.clone() }, &table));
        assert!(
            agrees(&trigger, &object(201, "a_different_table", "U")),
            "the parent may be outside the selected input"
        );
        assert!(!agrees(&trigger, &object(100, "archived_orders", "U")));
        assert!(!agrees(&trigger, &MssqlCatalogObject { schema: "audit".into(), ..table.clone() }));
        assert!(!agrees(&trigger, &object(100, "orders", "P")));
        assert!(!agrees(&trigger, &object(222, "orders", "U")));
    }

    #[test]
    fn parses_local_timestamps_and_rejects_conflicting_object_generations() {
        assert!(local_timestamp("2026-10-01T12:34:56.123").is_some());
        assert!(local_timestamp("2026-10-01T12:34:56Z").is_none());

        let first = MssqlCatalogObject {
            identity: MssqlObjectIdentity {
                database_id: 5,
                object_id: 100,
                created_without_offset: "2026-10-01T10:00:00.000".into(),
            },
            schema: "dbo".into(),
            name: "orders".into(),
            native_type: "U".into(),
            modified_without_offset: "2026-10-01T10:00:00.000".into(),
            parent_object_id: None,
            parent_schema: None,
            parent_name: None,
        };
        let modified =
            MssqlCatalogObject { modified_without_offset: "2026-10-01T11:00:00.000".into(), ..first.clone() };
        let mut subjects = MssqlCatalogSubjects::default();
        assert!(subjects.observe_object(&first));
        assert!(!subjects.observe_object(&modified));
    }

    /// A reference to a table doesn't know when the table was changed, and must not hide a later disagreement.
    #[test]
    fn a_table_that_changed_between_two_reads_is_refused_whatever_was_seen_first() {
        let identity = MssqlObjectIdentity {
            database_id: 5,
            object_id: 100,
            created_without_offset: "2026-10-01T10:00:00.000".into(),
        };
        let agree = |seen: [Option<&'static str>; 3]| {
            let mut subjects = MssqlCatalogSubjects::default();
            seen.into_iter().all(|modified| {
                subjects.insert(Subject {
                    identity: &identity,
                    schema: "dbo",
                    name: "orders",
                    modified,
                    native_type: "U",
                })
            })
        };
        let (first, later) = (Some("2026-10-01T11:00:00.000"), Some("2026-10-01T12:00:00.000"));
        assert!(agree([None, first, first]) && agree([first, None, first]) && agree([None, None, later]));
        assert!(!agree([None, first, later]));
        assert!(!agree([first, None, later]));
    }
}

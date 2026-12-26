//! Saved tables of a MySQL database with everything that a check of its indexes needs.
use super::*;
use culprit_model::coverage::ListedTables;

pub(in crate::checks_synthesis) type Saved = (CollectionDescription, Vec<TelemetryRecord>);

fn saved(dataset: SnapshotDataset, name: &str, rows: Vec<TelemetryRecord>, part: Option<SourcePart>) -> Saved {
    let source = CollectionDescription {
        target: shop(),
        partition: SourcePartition::Target,
        source: name.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records: rows.len() as u32,
            sources: vec![StateSourceCoverage::collected(name.into(), rows.len() as u32).with_part(part)],
        }),
    };
    (source, rows)
}

fn definition(id: &str, object_type: &str, properties: &[(&str, &str)]) -> NativeCatalogDefinition {
    NativeCatalogDefinition {
        identity: NativeIdentity::new(id).qualified("schema", "shop"),
        object_type: object_type.into(),
        properties: properties.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect(),
        definition: None,
        predicate: None,
        digests: Default::default(),
    }
}

fn counted(source: &str, catalog: NativeCatalogDefinition, counters: Vec<NativeCounterSample>) -> TelemetryRecord {
    let counters = NativeCounterSet {
        ratios: vec![],
        ratio_gaps: vec![],
        identity: catalog.identity.clone(),
        scope: MeasurementScope::Database,
        counters,
        properties: [("object_type".into(), catalog.object_type.clone())].into(),
    };
    let key = catalog.key().unwrap();
    let body = culprit_core::ObservationBody::CatalogCounters(Box::new(NativeCatalogCounters { catalog, counters }));
    TelemetryRecord::Operational(culprit_core::Observation::sample(source, key, body))
}

/// The database that all of these captures are of.
pub(in crate::checks_synthesis) fn shop() -> CollectionTarget {
    DatabaseIdentity::server(engine_ids::MYSQL, "shop", "mysql.internal", 3306, None).into()
}

/// The table `audit_events` with an index that a wider one covers.
pub(super) fn audit_events() -> [Saved; 4] {
    captures(&["audit_events"], None)
}

/// Each of these tables has an index that a wider one covers. The lists of tables and of indexes were read like this.
fn captures(names: &[&str], part: Option<ListedTables>) -> [Saved; 4] {
    let indexes = [("ix_customer", &["customer_id"][..]), ("ix_customer_created", &["customer_id", "created_at"])];
    lists(names, &["customer_id", "created_at"], &indexes, part)
}

/// The captures of tables, columns, foreign keys and indexes, in this order, of a database with this table alone. Each
/// index has its columns in order.
pub(in crate::checks_synthesis) fn table(name: &str, columns: &[&str], indexes: &[(&str, &[&str])]) -> [Saved; 4] {
    lists(&[name], columns, indexes, None)
}

/// The same for several tables that have the same columns and indexes.
fn lists(names: &[&str], columns: &[&str], indexes: &[(&str, &[&str])], part: Option<ListedTables>) -> [Saved; 4] {
    const TABLES: &str = "information_schema.tables";
    const COLUMNS: &str = "information_schema.columns";
    const KEYS: &str = "information_schema.key_column_usage";
    const INDEXES: &str = "information_schema.statistics";
    let (count, scope) = (CounterUnit::Count, MeasurementScope::Database);
    let (mut of_tables, mut of_columns, mut of_indexes) = (vec![], vec![], vec![]);
    for name in names {
        let shape = [("name", *name), ("engine", "InnoDB"), ("table_type", "BASE TABLE"), ("has_pk", "1")];
        let rows = NativeCounterSample::gauge("row_estimate", 250_000, count, scope, TABLES, "row_estimate");
        of_tables.push(counted(TABLES, definition(&format!("[\"{name}\"]"), "table", &shape), vec![rows]));
        for (place, column) in columns.iter().enumerate() {
            let ordinal = (place + 1).to_string();
            let shape = [("data_type", "bigint"), ("nullable", "NO"), ("extra", ""), ("ordinal", ordinal.as_str())];
            let named = [&[("table_name", *name), ("name", *column)][..], &shape].concat();
            let column = definition(&format!("[\"{name}\",\"{column}\"]"), "column", &named);
            let fact = ObjectDefinitionFact::NativeCatalog(Box::new(column));
            let record = ObjectDefinitionRecord::new(COLUMNS.into(), fact).unwrap();
            of_columns.push(TelemetryRecord::ObjectDefinition(record));
        }
        for (index, columns) in indexes {
            let part = |(place, column): (usize, &&str)| {
                format!(r#"{{"ordinal":{},"column":"{column}","descending":false}}"#, place + 1)
            };
            let parts = format!("[{}]", columns.iter().enumerate().map(part).collect::<Vec<_>>().join(","));
            let named =
                [("table_name", *name), ("index_name", *index), ("non_unique", "1"), ("columns", parts.as_str())];
            let properties = [&named[..], &[("index_type", "BTREE"), ("visible", "YES")]].concat();
            let index = definition(&format!("[\"{name}\",\"{index}\"]"), "index", &properties);
            of_indexes.push(counted(INDEXES, index, vec![]));
        }
    }
    let part = part.map(SourcePart::Tables);
    [
        saved(SnapshotDataset::Tables, TABLES, of_tables, part.clone()),
        saved(SnapshotDataset::Columns, COLUMNS, of_columns, None),
        saved(SnapshotDataset::ForeignKeys, KEYS, vec![], None),
        saved(SnapshotDataset::Indexes, INDEXES, of_indexes, part),
    ]
}

/// A tool that changes a table online fills a copy of it and swaps their names. The copy was in the list and then gone.
#[tokio::test]
async fn a_table_that_was_gone_when_its_list_ended_gets_no_finding_and_costs_no_other_one() {
    let judged = async |part: Option<ListedTables>| {
        let [tables, columns, keys, indexes] = captures(&["_audit_events_new", "audit_events"], part);
        let saved = async |(source, rows): Saved, sequence, family| {
            super::capture(source, rows, sequence, "2020-01-01T10:00:00Z", family).await
        };
        let tables = saved(tables, 251, EvidenceFamily::OperationalSamples).await;
        let columns = saved(columns, 252, EvidenceFamily::ObjectDefinitions).await;
        let keys = saved(keys, 253, EvidenceFamily::ObjectDefinitions).await;
        let indexes = saved(indexes, 254, EvidenceFamily::OperationalSamples).await;
        let beside = [&tables, &columns, &keys];
        let output = policy().synthesize_captures(&indexes, &beside, "2020-01-01T12:02:00Z", &display()).unwrap();
        output.validate().unwrap();
        let found = output.findings.iter().filter(|row| row.finding.check == "duplicate-index");
        let titles: Vec<_> = found.map(|row| row.finding.title.clone()).collect();
        (titles, output.description.context_issues.contains(&DerivedContextIssue::PartialCatalog))
    };
    let (both, is_partial) = judged(None).await;
    assert_eq!((both.len(), is_partial), (2, false), "{both:?}");
    let (kept, is_partial) = judged(Some(ListedTables::Without { gone: vec!["_audit_events_new".into()] })).await;
    let [title] = &kept[..] else { panic!("{kept:?}") };
    assert!(!is_partial && title.contains("audit_events") && !title.contains("_audit_events_new"), "{title}");
    // Too many tables came and went, so the parts are no list of any moment.
    let (none, is_partial) = judged(Some(ListedTables::Changed { changed: 11, of: 600, allowed: 10 })).await;
    assert!(none.is_empty() && is_partial, "{none:?}");
}

//! The selected file read owns its native row meaning. Core only binds these values into its envelopes.
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};
use std::collections::BTreeMap;

use culprit_check_kit::own_policies::SavedSetting;
use culprit_model::{
    Counter, DatabaseIdentity, MeasurementScope, NativeIdentity, Result, StateSourceCoverage, UtcInstant,
    catalog::{CatalogEvidence, CatalogExpression, NativeCatalogDefinition, Setting},
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
};
use culprit_protocol::{
    CapturedRead, CapturedReadFields, CollectionBudget, CollectionDescriptionFields, CollectionStop, ObservationFrame,
    Sample, SnapshotScope, SourcePartition,
};

use crate::{
    evidence::SqliteFact,
    file::{CLOCK_SQL, FilePragma, PragmaRow},
    reads::{self, DeclaredRead, FILE_SOURCE, FileDataset, FileScope, Listed, SEQUENCE_SOURCE, STAT_SOURCE},
    scan::scalar,
    session::FileSession,
};

pub struct SelectedHeader {
    pub database: DatabaseIdentity,
    pub read: &'static reads::Read,
    pub observed_from: UtcInstant,
}

pub struct Selection {
    pub header: SelectedHeader,
    pub until: UtcInstant,
    pub rows: Vec<SelectedRow>,
    pub scope: SnapshotScope,
}

pub enum SelectedRow {
    Setting(PragmaRow),
    Counters {
        source: &'static str,
        counters: Box<NativeCounterSet>,
    },
    Catalog(CatalogEvidence),
    /// A row of a dataset that only SQLite has.
    Own {
        source: &'static str,
        key: String,
        fact: SqliteFact,
    },
}

pub(crate) fn gauge(name: &str, count: Counter, unit: CounterUnit, source: &str, field: &str) -> NativeCounterSample {
    NativeCounterSample::gauge(name, count.get(), unit, MeasurementScope::Database, source, field)
}

pub(crate) fn counter_set(identity: NativeIdentity, counters: Vec<NativeCounterSample>) -> NativeCounterSet {
    NativeCounterSet {
        identity,
        scope: MeasurementScope::Database,
        counters,
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        properties: BTreeMap::new(),
    }
}

pub const SETTINGS_NAMESPACE: &str = "main.file";
pub const SETTINGS_CONTEXT: &str = "file";

impl From<PragmaRow> for SettingObservation {
    fn from(row: PragmaRow) -> Self {
        Self {
            source: FILE_SOURCE.into(),
            namespace: SETTINGS_NAMESPACE.into(),
            name: row.pragma.name().into(),
            scope: MeasurementScope::Database,
            nature: if matches!(row.pragma, FilePragma::PageCount | FilePragma::FreelistCount) {
                SettingNature::Measurement
            } else {
                SettingNature::Configuration
            },
            value: Some(row.raw),
            value_in_use: None,
            value_for_secondary: None,
            unit: None,
            native_context: Some(SETTINGS_CONTEXT.into()),
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_value: None,
            default_source: SettingDefaultSource::Unknown,
        }
    }
}

/// A file pragma supplies one raw value. A saved observation must match that exact shape,
/// including its native context and absence of separate effective or default values.
pub fn saved_setting(row: &SettingObservation) -> Option<SavedSetting> {
    if !row.is_valid() {
        return None;
    }
    let pragma = FilePragma::from_name(&row.name)?;
    let raw = row.value.clone()?;
    if *row != SettingObservation::from(PragmaRow { pragma, raw: raw.clone() }) {
        return None;
    }
    let setting = pragma.setting(raw).ok()?;
    Some(if row.nature == SettingNature::Measurement {
        SavedSetting::Measured
    } else {
        SavedSetting::Configured(Setting { scope: "database".into(), ..setting })
    })
}

pub(crate) fn accepts_catalog_kind(dataset: FileDataset, object_type: &str) -> bool {
    match dataset {
        FileDataset::Tables => object_type == "table",
        FileDataset::Indexes => object_type == "index",
        FileDataset::Columns => object_type == "column",
        FileDataset::ForeignKeys => object_type == "foreign-key-column",
        FileDataset::Objects => matches!(object_type, "table" | "index" | "view" | "trigger"),
        FileDataset::Triggers => object_type == "trigger",
        _ => false,
    }
}

/// Only `Tables` and `Indexes` datasets carry `CatalogCounters` records, and their counter list is always empty.
pub(crate) fn accepts_catalog_counters(dataset: FileDataset, object_type: &str, counter_count: usize) -> bool {
    accepts_catalog_kind(dataset, object_type)
        && matches!(dataset, FileDataset::Tables | FileDataset::Indexes)
        && counter_count == 0
}

fn gauge_unit(dataset: FileDataset, identity: &str, name: &str, source: &str, field: &str) -> Option<CounterUnit> {
    match dataset {
        FileDataset::Operational if name == identity && name == field && source == FILE_SOURCE => {
            match FilePragma::from_name(name)? {
                FilePragma::PageSize => Some(CounterUnit::Bytes),
                FilePragma::PageCount | FilePragma::FreelistCount => Some(CounterUnit::Count),
                _ => None,
            }
        }
        FileDataset::Operational
            if identity == "wal-file" && name == "wal-file-bytes" && source == "wal-file" && field == "bytes" =>
        {
            Some(CounterUnit::Bytes)
        }
        FileDataset::Sequences if source == SEQUENCE_SOURCE && name == "last-rowid" && field == "seq" => {
            Some(CounterUnit::Count)
        }
        FileDataset::Statistics
            if source == STAT_SOURCE
                && field == "stat"
                && name
                    .strip_prefix("estimate-")
                    .and_then(|index| index.parse::<u8>().ok().filter(|n| *n < 128 && n.to_string() == index))
                    .is_some() =>
        {
            Some(CounterUnit::Count)
        }
        _ => None,
    }
}

/// Validate a retained SQLite counter-set observation against this dataset's gauge rules.
pub(crate) fn accepts_counter_set(dataset: FileDataset, point: &NativeCounterSet) -> bool {
    point.scope == MeasurementScope::Database
        && point.is_valid()
        && point.identity.qualifiers.is_empty()
        && point.ratios.is_empty()
        && point.ratio_gaps.is_empty()
        && point.properties.is_empty()
        && !point.counters.is_empty()
        && point.counters.iter().all(|counter| {
            counter.nature == CounterNature::Gauge
                && counter.value.integer().is_some()
                && gauge_unit(dataset, &point.identity.id, &counter.key, &counter.native_object, &counter.native_name)
                    == Some(counter.unit)
        })
}

/// A missing or malformed row carries no evidence of an empty WAL.
pub fn retained_wal(point: &NativeCounterSet) -> Option<crate::file::SqliteFileHealth> {
    let [gauge] = point.counters.as_slice() else { return None };
    if point.identity.id != "wal-file" || !accepts_counter_set(FileDataset::Operational, point) {
        return None;
    }
    Some(crate::file::SqliteFileHealth { wal_bytes: Some(gauge.value.integer()? as f64), before: None })
}

impl reads::Read {
    pub fn capture(
        &'static self,
        file: &mut impl FileSession,
        database: &DatabaseIdentity,
        budget: &CollectionBudget,
    ) -> Result<Selection> {
        budget.validate()?;
        self.dataset.captured(file, database, budget)
    }
}

/// What one read found, and when the file's clock says that it began and ended. Every row is judged before one of them is
/// published.
pub(crate) fn captured<Read: Listed>(
    file: &mut impl FileSession,
    database: &DatabaseIdentity,
    budget: &CollectionBudget,
) -> Result<Selection> {
    let read = Read::READ.dataset.read();
    let observed_from = UtcInstant::parse(&scalar(file, CLOCK_SQL)?)?;
    let rows = <Read as Listed>::rows(file)?;
    let until = UtcInstant::parse(&scalar(file, CLOCK_SQL)?)?;
    let observation = FileObservation { database, start: observed_from.as_str(), until: until.as_str(), budget };
    let rows = observation.validate::<Read>(rows)?;
    let scope = match rows {
        Some(_) => SnapshotScope::complete(read.source),
        None => SnapshotScope::NotApplicable { source: read.source.into() },
    };
    let mut published = Vec::new();
    for row in rows.unwrap_or_default() {
        Read::publish(row, &mut published)?;
    }
    let header = SelectedHeader { database: database.clone(), read, observed_from };
    Ok(Selection { header, until, rows: published, scope })
}

pub(crate) fn counter(source: &'static str, identity: NativeIdentity, gauges: Vec<NativeCounterSample>) -> SelectedRow {
    SelectedRow::Counters { source, counters: Box::new(counter_set(identity, gauges)) }
}

/// How SQLite writes yes and no.
pub(crate) fn zero_or_one(yes: bool) -> String {
    u8::from(yes).to_string()
}

/// An object of the file's catalog. A property without a value is left out.
pub(crate) fn definition<const N: usize>(
    object_type: &str,
    id: String,
    properties: [(&str, Option<String>); N],
    ddl: Option<&str>,
) -> NativeCatalogDefinition {
    let properties = properties.into_iter().filter_map(|(name, value)| Some((name.to_owned(), value?)));
    NativeCatalogDefinition {
        identity: NativeIdentity::new(id).qualified("schema", "main"),
        object_type: object_type.into(),
        properties: properties.collect(),
        definition: ddl.map(CatalogExpression::version_only),
        predicate: None,
        digests: Default::default(),
    }
}

pub(crate) struct FileObservation<'a> {
    database: &'a DatabaseIdentity,
    start: &'a str,
    until: &'a str,
    budget: &'a CollectionBudget,
}

impl FileObservation<'_> {
    /// The same rows, once they are known to be whole.
    pub(crate) fn validate<E: DeclaredRead>(&self, rows: Option<Vec<E::Row>>) -> Result<Option<Vec<E::Row>>> {
        let is_applicable = rows.is_some();
        let source = E::READ.source_id()?;
        let observed_from = UtcInstant::parse(self.start)?;
        let observed_until = UtcInstant::parse(self.until)?;
        let (rows, coverage) = if let Some(rows) = rows {
            let count = u32::try_from(rows.len()).map_err(|_| CollectionStop::RowLimit.error())?;
            (rows, StateSourceCoverage::collected(E::READ.source.into(), count))
        } else {
            (Vec::new(), StateSourceCoverage::not_applicable(E::READ.source.into()))
        };
        let observed_at = observed_until.clone();
        let database = self.database.clone();
        let read: CapturedRead<E> = CapturedReadFields {
            description: CollectionDescriptionFields {
                source: source.clone(),
                target: database.clone().into(),
                scope: FileScope { database },
                partition: SourcePartition::Target,
                observation: ObservationFrame::Snapshot {
                    observed_from,
                    observed_until,
                    records: coverage.records,
                    sources: vec![coverage],
                },
                continuity: culprit_model::SourceContinuity::Unverified,
            },
            rows: rows
                .into_iter()
                .enumerate()
                .map(|(position, row)| Sample {
                    source: source.clone(),
                    key: position.to_string(),
                    observed_at: observed_at.clone(),
                    row,
                })
                .collect(),
            read_complete: true,
        };
        E::validate(&read, self.budget)?;
        Ok(is_applicable.then(|| read.rows.into_iter().map(|sample| sample.row).collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Answers;
    use culprit_model::native_counters::MeasurementValue;

    #[test]
    fn a_file_without_the_table_of_a_read_is_told_from_one_with_rows() {
        let database = DatabaseIdentity::file(crate::ID, "orders", "/fixture/orders.db".into());
        let clock = || vec![vec![Some("2026-03-01T10:00:00Z".to_owned())]];
        let captured = |answers: Vec<_>| {
            let read = FileDataset::Sequences.read();
            read.capture(&mut Answers(answers), &database, &CollectionBudget::default()).unwrap()
        };
        let without = captured(vec![clock(), vec![], clock()]);
        assert!(matches!(without.scope, SnapshotScope::NotApplicable { .. }) && without.rows.is_empty());
        let there = vec![vec![Some("1".to_owned())]];
        let rows = vec![vec![Some("orders".to_owned()), Some("41".to_owned())]];
        let with = captured(vec![clock(), there, rows, clock()]);
        assert!(matches!(with.scope, SnapshotScope::Available { complete: true, .. }) && with.rows.len() == 1);
    }

    fn retained(name: &str, value: &str, nature: SettingNature) -> SettingObservation {
        let row = PragmaRow { pragma: FilePragma::from_name(name).unwrap(), raw: value.into() };
        SettingObservation { nature, ..row.into() }
    }

    #[test]
    fn every_selected_pragma_round_trips_without_promoting_measurements_to_configuration() {
        for pragma in FilePragma::ALL {
            let (raw, measurement) = match pragma {
                FilePragma::JournalMode => ("wal", false),
                FilePragma::AutoVacuum => ("2", false),
                FilePragma::PageSize => ("4096", false),
                FilePragma::PageCount => ("128", true),
                FilePragma::FreelistCount => ("0", true),
                FilePragma::Encoding => ("UTF-8", false),
            };
            let saved = SettingObservation::from(PragmaRow { pragma, raw: raw.into() });
            match saved_setting(&saved).unwrap() {
                SavedSetting::Measured => assert!(measurement, "{raw}"),
                SavedSetting::Configured(setting) => {
                    assert!(!measurement, "{raw}");
                    assert_eq!((setting.name.as_str(), setting.value.as_str()), (pragma.name(), raw));
                    assert_eq!(setting.scope, "database");
                }
            }
        }
    }

    #[test]
    fn a_saved_setting_with_another_nature_or_origin_than_the_pragma_has_is_refused() {
        let wrong = |name, value, natures: [SettingNature; 3]| {
            natures.map(|nature| saved_setting(&retained(name, value, nature)))
        };
        let configured = [SettingNature::State, SettingNature::Measurement, SettingNature::Unknown];
        assert_eq!(wrong("journal_mode", "wal", configured), [None, None, None]);
        let measured = [SettingNature::Configuration, SettingNature::State, SettingNature::Unknown];
        assert_eq!(wrong("page_count", "128", measured), [None, None, None]);

        let mut wrong_source = retained("journal_mode", "wal", SettingNature::Configuration);
        wrong_source.source = "other".into();
        assert_eq!(saved_setting(&wrong_source), None);

        let mut with_default = retained("journal_mode", "wal", SettingNature::Configuration);
        with_default.default_source = SettingDefaultSource::NativeValue;
        with_default.default_value = Some("delete".into());
        assert!(with_default.is_valid());
        assert_eq!(saved_setting(&with_default), None);
    }

    #[test]
    fn retained_file_settings_reject_values_and_provenance_the_file_never_supplied() {
        let baseline = retained("journal_mode", "wal", SettingNature::Configuration);
        for case in ["effective", "secondary", "unit", "origin", "restart", "default"] {
            let mut changed = baseline.clone();
            match case {
                "effective" => changed.value_in_use = Some("delete".into()),
                "secondary" => changed.value_for_secondary = Some("delete".into()),
                "unit" => changed.unit = Some("ms".into()),
                "origin" => changed.native_source = Some("configuration".into()),
                "restart" => changed.pending_restart = Some(false),
                _ => changed.native_is_default = Some(false),
            }
            assert!(changed.is_valid(), "{case}");
            assert_eq!(saved_setting(&changed), None, "{case}");
        }
    }

    #[test]
    fn replay_keeps_empty_wal_distinct_from_the_other_operational_gauges() {
        let zero = Counter::new(0);
        let mut point = counter_set(
            NativeIdentity::new("wal-file"),
            vec![gauge("wal-file-bytes", zero, CounterUnit::Bytes, "wal-file", "bytes")],
        );
        let wal = retained_wal(&point).unwrap();
        assert_eq!(wal.wal_bytes, Some(0.0));
        assert!(wal.before.is_none());
        let pages = counter_set(
            NativeIdentity::new("page_count"),
            vec![gauge("page_count", zero, CounterUnit::Count, FILE_SOURCE, "page_count")],
        );
        assert!(retained_wal(&pages).is_none());
        point.counters[0].native_name = "count".into();
        assert!(retained_wal(&point).is_none());
        point.counters[0].native_name = "bytes".into();
        point.counters[0].unit = CounterUnit::Count;
        assert!(retained_wal(&point).is_none());
        point.counters[0].unit = CounterUnit::Bytes;
        point.counters.push(point.counters[0].clone());
        assert!(retained_wal(&point).is_none());
    }

    #[test]
    fn replay_decodes_the_selected_statistic_and_sequence_with_their_native_units() {
        let mut point = counter_set(
            NativeIdentity::new(r#"["orders","idx"]"#),
            vec![
                gauge("estimate-1", Counter::new(5), CounterUnit::Count, STAT_SOURCE, "stat"),
                gauge("estimate-0", Counter::new(12), CounterUnit::Count, STAT_SOURCE, "stat"),
            ],
        );
        let stat = crate::catalog_section::statistics(&point).unwrap();
        assert_eq!(stat.table, "orders");
        assert_eq!(stat.estimates, [Counter::new(12), Counter::new(5)]);
        point.counters[0].key = "estimate-2".into();
        assert!(crate::catalog_section::statistics(&point).is_err());
        let last = Counter::new(9_007_199_254_740_993);
        let mut point = counter_set(
            NativeIdentity::new("orders"),
            vec![gauge("last-rowid", last, CounterUnit::Count, SEQUENCE_SOURCE, "seq")],
        );
        assert_eq!(crate::catalog_section::sequence(&point).unwrap().last_rowid, last);
        point.counters[0].unit = CounterUnit::Bytes;
        assert!(crate::catalog_section::sequence(&point).is_err());
    }

    #[test]
    fn catalog_counters_are_accepted_only_for_empty_tables_and_indexes() {
        assert!(accepts_catalog_counters(FileDataset::Tables, "table", 0));
        assert!(accepts_catalog_counters(FileDataset::Indexes, "index", 0));
        assert!(!accepts_catalog_counters(FileDataset::Tables, "table", 1));
        assert!(!accepts_catalog_counters(FileDataset::Objects, "table", 0));
        assert!(!accepts_catalog_counters(FileDataset::Triggers, "trigger", 0));
    }

    #[test]
    fn accepts_counter_set_enforces_gauge_nature_u64_values_and_dataset_units() {
        let make = |identity: &str, samples: Vec<NativeCounterSample>| NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity::new(identity),
            scope: MeasurementScope::Database,
            counters: samples,
            properties: BTreeMap::new(),
        };
        let sample = |key: &str, value: u64, unit: CounterUnit, object: &str, name: &str| {
            NativeCounterSample::gauge(key, value, unit, MeasurementScope::Database, object, name)
        };

        assert!(!accepts_counter_set(FileDataset::Operational, &make("page_size", vec![])));
        assert!(accepts_counter_set(
            FileDataset::Operational,
            &make("page_size", vec![sample("page_size", 4096, CounterUnit::Bytes, FILE_SOURCE, "page_size")]),
        ));
        assert!(accepts_counter_set(
            FileDataset::Operational,
            &make("page_count", vec![sample("page_count", 10, CounterUnit::Count, FILE_SOURCE, "page_count")]),
        ));
        assert!(accepts_counter_set(
            FileDataset::Operational,
            &make("wal-file", vec![sample("wal-file-bytes", 8192, CounterUnit::Bytes, "wal-file", "bytes")]),
        ));
        assert!(accepts_counter_set(
            FileDataset::Sequences,
            &make("orders", vec![sample("last-rowid", 99, CounterUnit::Count, SEQUENCE_SOURCE, "seq")]),
        ));
        assert!(accepts_counter_set(
            FileDataset::Statistics,
            &make("[\"orders\",\"idx\"]", vec![sample("estimate-127", 50, CounterUnit::Count, STAT_SOURCE, "stat")]),
        ));
        assert!(!accepts_counter_set(
            FileDataset::Statistics,
            &make("[\"orders\",\"idx\"]", vec![sample("estimate-128", 50, CounterUnit::Count, STAT_SOURCE, "stat")]),
        ));
        assert!(!accepts_counter_set(
            FileDataset::Statistics,
            &make("[\"orders\",\"idx\"]", vec![sample("estimate-00", 50, CounterUnit::Count, STAT_SOURCE, "stat")]),
        ));
        assert!(!accepts_counter_set(
            FileDataset::Operational,
            &make("page_size", vec![sample("page_size", 4096, CounterUnit::Count, FILE_SOURCE, "page_size")]),
        ));
        assert!(!accepts_counter_set(
            FileDataset::Settings,
            &make("page_size", vec![sample("page_size", 4096, CounterUnit::Bytes, FILE_SOURCE, "page_size")]),
        ));

        let mut wrong_nature = sample("page_size", 4096, CounterUnit::Bytes, FILE_SOURCE, "page_size");
        wrong_nature.nature = CounterNature::Cumulative;
        assert!(!accepts_counter_set(FileDataset::Operational, &make("page_size", vec![wrong_nature])));

        let mut real_value = sample("page_size", 4096, CounterUnit::Bytes, FILE_SOURCE, "page_size");
        real_value.value = MeasurementValue::Real(4096.0);
        assert!(!accepts_counter_set(FileDataset::Operational, &make("page_size", vec![real_value])));

        for bad in ["-1", "18446744073709551616", "not-a-number"] {
            let original =
                make("page_size", vec![sample("page_size", 4096, CounterUnit::Bytes, FILE_SOURCE, "page_size")]);
            assert!(accepts_counter_set(FileDataset::Operational, &original));
            let mut wire = serde_json::to_value(&original).unwrap();
            wire["counters"][0]["value"]["value"] = serde_json::json!(bad);
            assert!(serde_json::from_value::<NativeCounterSet>(wire).is_err());
        }
    }
}

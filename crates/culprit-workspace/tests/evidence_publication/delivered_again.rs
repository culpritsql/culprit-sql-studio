//! Every retry must produce identical rows. Conflicting copies hide the analysis from warehouse views
//! and can cause duplicate notifications. A change to the projection requires a new delivery contract.
//! Replay saved captures independently of the current fixture builders and compare every column.
use crate::capture_fixtures::{
    Recovery, collector_connections::*, deadlocks::deadlock, derived_diagnoses::derived_diagnosis_evidence_cases,
    object_definitions::object_definition_evidence_cases, tuning::tuning_evidence_cases,
};
use culprit_core::{
    evidence::Envelope,
    telemetry::{CollectionDescription, ExportedRecord, TelemetryRecord},
};
use culprit_evidence::{
    analytical::{
        catalog::{LogicalCatalog, PhysicalCatalog},
        publication,
        schema::LogicalSchema,
        test_support::JsonProjection,
    },
    delivery::{
        contract::Contract,
        recovery::{TypedRecoveryRecords, reopen},
    },
};
use culprit_model::{Result, plan::digest};
use culprit_workspace::fixture_admission::recorded;
use flate2::{Compression, GzBuilder, read::GzDecoder};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
};

const CAPTURES: &str = "../../tests/support/delivered-captures.json.gz";
/// The contract, and then each column with its digest.
const COLUMNS: &str = "../../tests/support/delivered-columns.txt";
const RECORD: &str = "CULPRIT_RECORD_DELIVERED_ROWS";
const DESTINATION: &str = "logical:delivered-again";

type Capture = (CollectionDescription, Vec<TelemetryRecord>);
type Columns = BTreeMap<String, Vec<Value>>;

struct Writer {
    logical: LogicalCatalog,
    physical: PhysicalCatalog<JsonProjection>,
}
impl Writer {
    fn new() -> Self {
        Self { logical: LogicalCatalog::new().unwrap(), physical: PhysicalCatalog::new().unwrap() }
    }

    fn contract(&self) -> String {
        let schema = self.logical.digest().into();
        Contract::new("pipeline".into(), "shard-0".into(), DESTINATION.into(), schema).unwrap().id().unwrap()
    }

    /// Adds what a collector sends for this capture: its rows in each table, and the row that says that it is complete.
    async fn deliver(&self, sequence: u64, (source, records): Capture, columns: &mut Columns) -> Result<()> {
        let archive = Recovery::try_capture(DESTINATION, self.logical.digest(), source, records, sequence)?;
        let range = reopen(&archive, &archive.manifest.range_id).await?;
        let mut written = Vec::new();
        for batch in range.manifest().batches.iter().filter(|batch| batch.delivery_required) {
            let envelope = Envelope::committed(&range, &batch.batch_id)?;
            let mut rows = TypedRecoveryRecords::<ExportedRecord>::open(&archive, batch).await?;
            for ordinal in 1..=batch.rows.len() {
                let row = rows.next().await?.expect("the archive has each row of its receipts");
                written.push((self.logical.get(batch.stream)?, envelope.input(ordinal, &row)?));
            }
        }
        written.push((self.logical.publication(), publication::input(&self.physical, &range)?));
        let mut values = Vec::new();
        for (schema, row) in &written {
            let names = schema.columns().into_iter().map(|column| format!("{}.{}", schema.table(), column.name));
            values.extend(names.zip(schema.project(row)?));
        }
        for (column, value) in values {
            columns.entry(column).or_default().push(value);
        }
        Ok(())
    }

    fn digests(&self, columns: &Columns) -> BTreeMap<String, String> {
        let tables = self.logical.schemas().map(|(_, schema)| schema).chain([self.logical.publication()]);
        for table in tables.map(LogicalSchema::table) {
            let is_written = columns.keys().any(|column| column.split('.').next() == Some(table));
            assert!(is_written, "no capture writes a row of {table}");
        }
        let column =
            |(name, values): (&String, &Vec<Value>)| (name.clone(), digest(&serde_json::to_vec(values).unwrap()));
        columns.iter().map(column).collect()
    }
}

fn fixtures() -> impl Iterator<Item = Capture> {
    let recorded = GzDecoder::new(File::open(recorded::CAPTURES).unwrap());
    let recorded: BTreeMap<String, Value> = serde_json::from_reader(recorded).unwrap();
    let (deadlocked, victim) = deadlock("UPDATE dbo.orders SET quantity = 1".into());
    recorded
        .into_values()
        .filter_map(|capture| serde_json::from_value(capture).ok())
        .chain(derived_diagnosis_evidence_cases())
        .chain(object_definition_evidence_cases())
        .chain(tuning_evidence_cases().into_iter().map(|(_, source, records)| (source, records)))
        .chain(CollectorConnectionCase::ALL.map(collector_connection_evidence))
        .chain([(deadlocked, vec![victim])])
}

fn shows_a_new_field(value: &Value, path: &str, known: &mut BTreeSet<String>) -> bool {
    match value {
        Value::Object(fields) if !fields.is_empty() => {
            let kind = ["stream", "kind"].iter().find_map(|tag| fields.get(*tag)?.as_str()).unwrap_or_default();
            // Visit every child so subsequent captures see the complete set of recorded paths.
            let mut found = false;
            for (name, value) in fields {
                found |= shows_a_new_field(value, &format!("{path}{kind}.{name}"), known);
            }
            found
        }
        Value::Array(values) if !values.is_empty() => {
            let item_path = format!("{path}[]");
            let mut found = false;
            for value in values {
                found |= shows_a_new_field(value, &item_path, known);
            }
            found
        }
        value => {
            let is_empty = value.is_null() || value.is_object() || value.is_array();
            known.insert(if is_empty { format!("{path}?") } else { path.into() })
        }
    }
}

async fn record(writer: &Writer) {
    let (mut delivered, mut columns, mut known) = (Vec::new(), Columns::new(), BTreeSet::new());
    for capture in fixtures() {
        let mut rows = Columns::new();
        // Some fixtures are there to be refused. They never arrive in a warehouse.
        let is_refused = writer.deliver(delivered.len() as u64 + 1, capture.clone(), &mut rows).await.is_err();
        if is_refused || !shows_a_new_field(&serde_json::to_value(&capture).unwrap(), "", &mut known) {
            continue;
        }
        for (column, values) in rows {
            columns.entry(column).or_default().extend(values);
        }
        delivered.push(capture);
    }
    let digests = writer.digests(&columns);
    let mut file = GzBuilder::new().mtime(0).write(Vec::new(), Compression::best());
    serde_json::to_writer(&mut file, &delivered).unwrap();
    fs::write(CAPTURES, file.finish().unwrap()).unwrap();
    let digests = digests.iter().map(|(column, digest)| format!("{column} {digest}\n")).collect::<String>();
    fs::write(COLUMNS, format!("{}\n{digests}", writer.contract())).unwrap();
}

#[tokio::test]
async fn a_range_that_is_delivered_again_writes_the_rows_that_the_warehouse_has() {
    let writer = Writer::new();
    let recorded = match fs::read_to_string(COLUMNS) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => panic!("Could not read {COLUMNS} ({error})"),
    };
    let mut lines = recorded.lines();
    if lines.next() != Some(writer.contract().as_str()) {
        // Nobody can record again under the same contract, because that would only hide the contradiction.
        let is_asked = std::env::var(RECORD).as_deref() == Ok("1");
        assert!(is_asked, "Ranges are delivered under another contract now. Run this test once with {RECORD}=1.");
        return record(&writer).await;
    }
    let captures: Vec<Capture> = serde_json::from_reader(GzDecoder::new(File::open(CAPTURES).unwrap()))
        .expect("An archive has captures that can't be read any more. Raise EXPORT_FORMAT_VERSION.");
    let mut columns = Columns::new();
    for (sequence, capture) in (1..).zip(captures) {
        writer.deliver(sequence, capture, &mut columns).await.unwrap();
    }
    let recorded = lines.map(|line| line.split_once(' ').unwrap()).collect::<BTreeMap<_, _>>();
    let written = writer.digests(&columns);
    let is_changed = |(column, digest): &(&String, &String)| recorded.get(column.as_str()) != Some(&digest.as_str());
    let changed = written.iter().filter(is_changed).map(|(column, _)| column).collect::<Vec<_>>();
    assert!(
        changed.is_empty() && recorded.len() == written.len(),
        "The same captures now write different values in {changed:#?}.\n\
         A range that is delivered again would contradict the rows that the warehouse has. Raise PREPARATION_VERSION in \
         crates/culprit-evidence/src/analytical/prepared.rs, and then run this test once with {RECORD}=1."
    );
}

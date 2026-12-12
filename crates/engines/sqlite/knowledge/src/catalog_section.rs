//! Present observed file catalog metadata without reading definition text.

use std::collections::BTreeMap;

use culprit_model::{
    Counter, GenericSection, LocalizedText, Result, SectionCell, SectionEntry, SectionHeader, SectionValue, message,
    native_counters::NativeCounterSet,
};

use crate::{
    catalog::{ObjectKind, SequenceRow, Stat1Row},
    invalid, label,
    reads::FileDataset,
    retained_catalog::RecordedRow,
    selected::{accepts_catalog_kind, accepts_counter_set},
};

pub enum CatalogRows {
    Objects(Vec<CatalogObject>),
    Triggers(Vec<CatalogObject>),
    Statistics(Vec<Stat1Row>),
    Sequences(Vec<SequenceRow>),
}

pub struct CatalogObject {
    pub name: String,
    pub kind: ObjectKind,
    pub table: String,
    pub table_kind: Option<String>,
    pub root_page: Option<Counter>,
}

impl CatalogObject {
    pub fn from_record(dataset: FileDataset, row: RecordedRow<'_>) -> Result<Self> {
        if !accepts_catalog_kind(dataset, row.kind)
            || row.identity.qualifiers.len() != 1
            || row.identity.qualifiers.get("schema").is_none_or(|schema| schema != "main")
        {
            return Err(invalid());
        }
        let name = row.properties.get("name").filter(|name| label(name)).ok_or_else(invalid)?;
        let table = row.properties.get("table_name").filter(|name| label(name)).ok_or_else(invalid)?;
        if *name != row.identity.id {
            return Err(invalid());
        }
        let kind = match row.kind {
            "table" => ObjectKind::Table,
            "index" => ObjectKind::Index,
            "view" => ObjectKind::View,
            "trigger" => ObjectKind::Trigger,
            _ => return Err(invalid()),
        };
        let table_kind = row.properties.get("table_kind").cloned();
        if table_kind.as_deref().is_some_and(|kind| !matches!(kind, "table" | "virtual")) {
            return Err(invalid());
        }
        let root_page = row
            .properties
            .get("root_page")
            .map(|page| page.parse::<u64>().map(Counter::new).map_err(|_| invalid()))
            .transpose()?
            .filter(|page| page.get() != 0);
        Ok(Self { name: name.clone(), kind, table: table.clone(), table_kind, root_page })
    }
}

pub fn statistics(point: &NativeCounterSet) -> Result<Stat1Row> {
    if !accepts_counter_set(FileDataset::Statistics, point) {
        return Err(invalid());
    }
    let (table, index) = serde_json::from_str(&point.identity.id).map_err(|_| invalid())?;
    let mut positions = BTreeMap::new();
    for gauge in &point.counters {
        let position = gauge.key.strip_prefix("estimate-").and_then(|n| n.parse::<usize>().ok()).ok_or_else(invalid)?;
        let value = Counter::new(gauge.value.integer().ok_or_else(invalid)?);
        if positions.insert(position, value).is_some() {
            return Err(invalid());
        }
    }
    let estimates =
        (0..point.counters.len()).map(|i| positions.remove(&i).ok_or_else(invalid)).collect::<Result<_>>()?;
    let row = Stat1Row { table, index, estimates };
    row.is_valid().then_some(row).ok_or_else(invalid)
}

pub fn sequence(point: &NativeCounterSet) -> Result<SequenceRow> {
    let [gauge] = point.counters.as_slice() else { return Err(invalid()) };
    if !accepts_counter_set(FileDataset::Sequences, point) || !label(&point.identity.id) {
        return Err(invalid());
    }
    let last_rowid = Counter::new(gauge.value.integer().ok_or_else(invalid)?);
    Ok(SequenceRow { table: point.identity.id.clone(), last_rowid })
}

impl CatalogRows {
    pub fn word(self, mut header: SectionHeader) -> GenericSection {
        use culprit_model::SectionBody;

        let mut body = SectionBody::default();
        match self {
            Self::Objects(rows) => {
                header.id = "file-catalog-objects".into();
                header.title = LocalizedText::new(message!("provider.sqlite.catalog_section.objects"));
                body.entries = rows.into_iter().map(object_entry).collect();
            }
            Self::Triggers(rows) => {
                header.id = "file-catalog-triggers".into();
                header.title = LocalizedText::new(message!("provider.sqlite.catalog_section.triggers"));
                body.entries = rows.into_iter().map(object_entry).collect();
            }
            Self::Statistics(rows) => {
                header.id = "file-catalog-statistics".into();
                header.title = LocalizedText::new(message!("provider.sqlite.catalog_section.statistics"));
                body.summary = Some(LocalizedText::new(message!("provider.sqlite.catalog_section.statistics_scope")));
                body.entries = rows.into_iter().map(statistics_entry).collect();
            }
            Self::Sequences(rows) => {
                header.id = "file-catalog-sequences".into();
                header.title = LocalizedText::new(message!("provider.sqlite.catalog_section.sequences"));
                body.entries = rows.into_iter().map(sequence_entry).collect();
            }
        }
        GenericSection { header, body }
    }
}

fn object_entry(row: CatalogObject) -> SectionEntry {
    let kind = match (row.kind, row.table_kind.as_deref()) {
        (ObjectKind::Table, Some("virtual")) => message!("provider.sqlite.catalog_section.virtual_table"),
        (ObjectKind::Table, _) => message!("provider.sqlite.catalog_section.table"),
        (ObjectKind::Index, _) => message!("provider.sqlite.catalog_section.index"),
        (ObjectKind::View, _) => message!("provider.sqlite.catalog_section.view"),
        (ObjectKind::Trigger, _) => message!("provider.sqlite.catalog_section.trigger"),
    };
    let mut values = Vec::new();
    if matches!(row.kind, ObjectKind::Index | ObjectKind::Trigger) {
        values.push(text_value("relation", message!("provider.sqlite.catalog_section.relation"), row.table));
    }
    if let Some(page) = row.root_page {
        values.push(text_value(
            "root-page",
            message!("provider.sqlite.catalog_section.root_page"),
            page.get().to_string(),
        ));
    }
    entry(row.name, LocalizedText::new(kind), values)
}

fn statistics_entry(row: Stat1Row) -> SectionEntry {
    let mut values = Vec::new();
    if let Some(index) = row.index {
        values.push(text_value("index", message!("provider.sqlite.catalog_section.index"), index));
    }
    if let Some(first) = row.estimates.first() {
        values.push(text_value(
            "row-estimate",
            message!("provider.sqlite.catalog_section.row_estimate"),
            first.get().to_string(),
        ));
    }
    for (offset, estimate) in row.estimates.iter().skip(1).enumerate() {
        let prefix = offset + 1;
        values.push(text_value(
            &format!("prefix-{prefix}"),
            message!("provider.sqlite.catalog_section.prefix_estimate", prefix = prefix),
            estimate.get().to_string(),
        ));
    }
    entry(row.table, LocalizedText::new(message!("provider.sqlite.catalog_section.planner_estimate")), values)
}

fn sequence_entry(row: SequenceRow) -> SectionEntry {
    let values = vec![text_value(
        "last-rowid",
        message!("provider.sqlite.catalog_section.high_water"),
        row.last_rowid.get().to_string(),
    )];
    entry(row.table, LocalizedText::new(message!("provider.sqlite.catalog_section.sequence_scope")), values)
}

fn text_value(key: &str, label: culprit_model::i18n::Message, value: String) -> SectionValue {
    // Decimal text carries all 64 bits through JSON and the generic renderer.
    SectionValue {
        key: key.into(),
        label: LocalizedText::new(label),
        cell: SectionCell::Text { text: LocalizedText::raw(value) },
    }
}

fn entry(title: String, explanation: LocalizedText, values: Vec<SectionValue>) -> SectionEntry {
    SectionEntry { title: LocalizedText::raw(title), explanation, values, investigation: vec![], verification: vec![] }
}

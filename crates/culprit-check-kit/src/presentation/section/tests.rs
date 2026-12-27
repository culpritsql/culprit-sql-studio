use super::*;
use crate::{sections::GenericDecl, sections::SectionTitle, test_support::ScanFixture};
use culprit_model::{
    Counter, LocalizedText, SourceOutcome, SourceState, Unit, UtcInstant, catalog_key, i18n::MessageValue, message,
};

const RIVER: GenericDecl = GenericDecl {
    id: "river",
    source: "river-gauge",
    title: SectionTitle::new(catalog_key!("view.native_failures.cause.unknown.title")),
    invalid: catalog_key!("view.native_failures.cause.unknown.explanation"),
    fields: &["name"],
};

fn is_ours(_: &EngineId, source: &str) -> bool {
    source == RIVER.source
}

fn redacted() -> SqlDisclosure {
    SqlDisclosure::redacted(ScanFixture::healthy().admit().engine())
}

fn river(entries: usize) -> GenericSection {
    let entry = |_| SectionEntry {
        title: RIVER.title.localized(),
        explanation: LocalizedText::engine("what the gauge wrote"),
        values: vec![SectionValue::new(
            "name",
            LocalizedText::engine("Name"),
            SectionCell::name("gauge password=pa55"),
        )],
        investigation: Vec::new(),
        verification: Vec::new(),
    };
    let origin = SectionProvenance {
        engine: ScanFixture::healthy().admit().engine().id(),
        scan_id: None,
        database: None,
        taken_at: UtcInstant::parse("2026-10-11T12:00:00Z").unwrap(),
    };
    let outcome = SourceOutcome { source: RIVER.source_id(), state: SourceState::Collected, reason: None };
    let body = SectionBody { entries: (0..entries).map(entry).collect(), ..Default::default() };
    RIVER.section(origin, &outcome, Some(entries as u32), Vec::new(), body)
}

#[test]
fn a_cell_is_kept_by_its_type_whatever_its_key_says() {
    let name = "731204";
    let mask = SectionMask::new(redacted(), &is_ours);
    let number = || MessageValue::Digits("42".into());
    let kept = [
        SectionCell::Missing,
        SectionCell::Text {
            text: message!("evidence.cli.entries_shown", shown = number(), available = number()).into(),
        },
        SectionCell::Number { value: 0.5, unit: Unit::Ratio },
        SectionCell::Counter { value: Counter::new(u64::MAX) },
        SectionCell::Code { code: Counter::new(824) },
        SectionCell::Time { at: UtcInstant::parse("2026-10-11T12:00:00Z").unwrap() },
        SectionCell::LocalTime { at: "2026-10-11T12:00:00.123".into() },
    ];
    let named = SectionCell::name(name);
    let withheld = SectionCell::Text { text: LocalizedText::engine("…") };
    let cases = kept.into_iter().map(|cell| (cell.clone(), cell)).chain([
        (named.clone(), named),
        (SectionCell::name("replica password=pa55"), SectionCell::name("replica password=…")),
        // A number or a time in untyped text says nothing about what it is.
        (SectionCell::Text { text: LocalizedText::engine(name) }, withheld.clone()),
        (SectionCell::Text { text: LocalizedText::engine("2026-10-11T12:00:00Z") }, withheld),
        (SectionCell::LocalTime { at: name.into() }, SectionCell::LocalTime { at: "…".into() }),
    ]);
    for (cell, shared) in cases {
        for key in ["session_id", "rows"] {
            let mut value = SectionValue { key: key.into(), label: LocalizedText::engine("…"), cell: cell.clone() };
            mask.value(&mut value);
            assert_eq!(value.cell, shared, "{key}");
        }
    }
}

#[test]
fn only_a_source_of_ours_keeps_its_name_whatever_it_looks_like() {
    let source = |name: &str| SourceId::try_from(name.to_owned()).unwrap();
    let secret = "gauge password=pa55";
    let shown = |is_ours: &dyn Fn(&EngineId, &str) -> bool| {
        let mut section = river(1);
        section.header.sources[0].source = source(secret);
        SectionMask::new(redacted(), is_ours).section(&mut section);
        section
    };
    assert_eq!(shown(&|_, _| true).header.sources[0].source, source(secret));

    let masked = shown(&is_ours);
    assert_eq!(masked.header.sources[0].source, source("gauge password=…"));
    let wire = serde_json::to_string(&masked).unwrap();
    assert!(!wire.contains("pa55") && !wire.contains("what the gauge wrote"), "{wire}");
}

#[test]
fn a_brief_answer_says_how_many_entries_it_left_out() {
    let all = river(BRIEF_ENTRY_LIMIT + 2);
    assert_eq!(brief_json(&all)["entries"], json!({"available": 7, "presented": 5}));
    assert_eq!(brief_json(&all)["body"]["entries"].as_array().unwrap().len(), BRIEF_ENTRY_LIMIT);
    assert!(brief_text(&all).ends_with("Entries shown: 5; available: 7."), "{}", brief_text(&all));

    let few = river(1);
    assert_eq!(brief_json(&few)["entries"], json!({"available": 1, "presented": 1}));
    assert!(!brief_text(&few).contains("Entries shown"));
}

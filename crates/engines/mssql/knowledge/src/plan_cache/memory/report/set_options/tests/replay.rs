//! A pair of entries that used different SET options, one already resident in the previous selection.
use super::{context, pair};
use crate::dataset::MssqlDataset;
use crate::{
    own_reports::{MssqlReport, MssqlReportKind, cache_entry_memory::text},
    plan_cache::memory::{CacheEntryMemoryFocus, MssqlCacheEntryMemory},
    test_support::saved::{Fact, Read, Row, Source, capture, compared_with},
};
use culprit_model::{Metric, NativeIdentity, Result};
use culprit_mssql_portable::reports::cache_memory::CacheEntryMemoryReport;
use culprit_protocol::{
    NativeReadContext,
    saved_report::{SavedExplain, SavedReports},
};

fn selected(context: NativeReadContext, entries: Vec<MssqlCacheEntryMemory>) -> (Source, Vec<Row>) {
    let focus = CacheEntryMemoryFocus {
        context: NativeReadContext { observed_until: context.observed_from.clone(), ..context.clone() },
        statements: entries.iter().flat_map(|entry| entry.statements.iter().map(|s| s.context.clone())).collect(),
    };
    let source = Source::new(context, MssqlDataset::CacheEntryMemory, "selected-cache-memory", entries.len() as u32)
        .scoped(Fact::CacheEntryMemoryScope { focus: Box::new(focus) });
    let rows = entries
        .into_iter()
        .map(|entry| source.row(entry.key().unwrap(), Fact::MssqlCacheEntryMemory(Box::new(entry))))
        .collect();
    (source, rows)
}

fn replay<'a>(current: &Read<'a>, previous: Read<'a>) -> Result<CacheEntryMemoryReport> {
    let registered = Fact::SAVED.iter().find(|saved| saved.kind == MssqlReportKind::CacheEntryMemory).unwrap();
    let SavedExplain::WithCompanions(explain) = registered.explain else { panic!("expected support for a baseline") };
    let MssqlReport::CacheEntryMemory(report) = explain(current, &compared_with(previous))? else {
        panic!("expected cache memory")
    };
    Ok(*report)
}

fn comparison() -> CacheEntryMemoryReport {
    let (left, right) = pair(0, 32);
    let mut earlier = left.entry.clone();
    earlier.observed_at = "2020-01-01T11:00:00Z".into();
    let before = NativeReadContext {
        observed_from: earlier.observed_at.clone(),
        observed_until: "2020-01-01T11:00:01Z".into(),
        ..context()
    };
    let (original, retained) = selected(before, vec![earlier]);
    let (latest, rows) = selected(context(), vec![left.entry, right.entry]);
    let (then, now) = (capture("then"), capture("now"));
    replay(&latest.read(&now, &rows), original.read(&then, &retained)).unwrap()
}

#[test]
fn the_previous_read_cannot_be_the_same_capture_or_qualify_an_entry_with_foreign_context() {
    let (left, right) = pair(0, 32);
    let (latest, rows) = selected(context(), vec![left.entry, right.entry]);
    let (then, now) = (capture("then"), capture("now"));
    let read = latest.read(&now, &rows);
    assert!(replay(&read, read.clone()).is_err());
    let mut previous = latest.read(&then, &rows);
    assert!(replay(&read, previous.clone()).unwrap().comparison.is_none(), "overlapping selections are not ordered");
    previous.execution = Some(&latest.context);
    assert!(replay(&read, previous.clone()).is_err());
    previous.execution = None;
    let identity = NativeIdentity::new("other-entry");
    previous.rows[0].sample.identity = Some(&identity);
    assert!(replay(&read, previous).is_err());
}

#[test]
fn a_change_only_links_to_one_resident_entry_and_a_distinct_new_context() {
    let mut report = comparison();
    let changes = report.comparison.as_mut().unwrap();
    assert_eq!((changes.entries_before, changes.entries_after), (1, 2));
    assert_eq!(changes.retained_entries.len(), 1);
    assert_eq!(changes.additional_contexts.len(), 1);
    let anchor = changes.retained_entries[0].clone();
    changes.additional_contexts[0].explanation = "Additional context".into();
    changes.retained_entries[0].explanation = "Still resident".into();
    let shown = text(&report);
    assert!(shown.contains("Still resident") && shown.contains("Additional context"));

    let mut self_link = report.clone();
    self_link.comparison.as_mut().unwrap().additional_contexts[0].right_observation_key =
        anchor.observation_key.clone();
    assert!(!text(&self_link).contains("Additional context"));
    let mut same_read = report.clone();
    same_read.comparison.as_mut().unwrap().retained_entries[0].baseline_observation_key =
        anchor.observation_key.clone();
    assert!(!text(&same_read).contains("Still resident"));

    for duplicate_previous in [true, false] {
        let mut ambiguous = report.clone();
        let mut duplicate = anchor.clone();
        if duplicate_previous {
            duplicate.observation_key = "different-current".into();
        } else {
            duplicate.baseline_observation_key = "different-baseline".into();
        }
        ambiguous.comparison.as_mut().unwrap().retained_entries.push(duplicate);
        let shown = text(&ambiguous);
        assert!(!shown.contains("Still resident") && !shown.contains("Additional context"));
    }
}

#[test]
fn the_brief_mentions_only_visible_unambiguous_pairs_and_bounds_metrics_and_notes() {
    let mut report = comparison();
    report.context_differences[0].explanation = "Different settings".into();
    report.entries[0].metrics = (1..=4).map(|i| Metric::text(format!("Metric {i}"), "value")).collect();
    report.limitations = (1..=9).map(|i| format!("Caveat {i}")).collect();
    let shown = text(&report);
    assert!(shown.contains("Metric 3") && !shown.contains("Metric 4"));
    assert!(shown.contains("Caveat 8") && !shown.contains("Caveat 9"));
    assert!(shown.contains("Different settings"));

    let mut self_link = report.clone();
    let difference = &mut self_link.context_differences[0];
    difference.right_observation_key.clone_from(&difference.left_observation_key);
    assert!(!text(&self_link).contains("Different settings"));
    let mut duplicated = report.clone();
    duplicated.entries.push(duplicated.entries[0].clone());
    assert!(!text(&duplicated).contains("Different settings"));
    let mut filler = report.entries[0].clone();
    filler.observation_key = "unused".into();
    for _ in 0..culprit_check_kit::presentation::text::BRIEF_FINDING_LIMIT {
        report.entries.insert(0, filler.clone());
    }
    assert!(!text(&report).contains("Different settings"));
}

#[test]
fn the_warehouse_requires_the_focus_and_the_scan_requires_the_declared_report_title() {
    use crate::{report_sections, warehouse_replay::companion_primary};
    use culprit_check_kit::sections::DetailSection;
    use culprit_protocol::WarehousePrimary;
    let (left, _) = pair(0, 32);
    let (source, _) = selected(context(), vec![left.entry]);
    assert_eq!(companion_primary(&source, source.scope.as_deref()), Some(WarehousePrimary::CacheEntryMemory));
    assert_eq!(companion_primary(&source, None::<&Fact>), None);

    let mut report = comparison();
    let section = || DetailSection::new("cache_entry_memory", source.context.section_origin().unwrap(), None);
    report_sections::cache_entry_memory(&report, section()).unwrap();
    report.title = "An unrelated report".into();
    assert!(report_sections::cache_entry_memory(&report, section()).is_err());
}

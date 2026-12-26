use super::*;
use crate::indexes::catalog::KeyLayout;
use crate::views::comparison::CatalogRows;
use culprit_check_kit::test_support::{ScanFixture, profile::PROFILE};
use culprit_model::{
    CounterStart,
    catalog::{ConstraintKind, TableStorage},
    coverage::{SourceState, sources},
    profile::ReportingProfile,
    t,
};

const START: &str = "2026-03-04T10:00:00Z";
const CHANGED: &str = "2026-03-04T10:05:00Z";
const END: &str = "2026-03-04T10:10:00Z";

fn statistics_time(name: &str, at: &str) -> (TableKey, (EventTable, UtcInstant)) {
    (key("shop", name), (EventTable::new("shop", name), UtcInstant::parse(at).unwrap()))
}

#[test]
fn statistics_limit_keeps_the_newest_instants_before_formatting_the_timeline() {
    let fraction = "2026-03-04T10:00:00.000000001Z";
    let mut current = StatisticsTimes::from([statistics_time("first", START), statistics_time("later", fraction)]);
    current.extend((1..MAX_STATISTICS).map(|i| statistics_time(&format!("t{i}"), CHANGED)));
    let retained = statistics_changes::<()>(current, &StatisticsTimes::new(), HistoryStart::Lookback(0.0));
    assert_eq!(retained.len(), MAX_STATISTICS);
    assert_eq!(retained.last().unwrap().at, fraction);
    assert!(!retained.iter().any(|event| event.at == START));
}

#[test]
fn statistics_require_an_advance_beyond_the_previous_read_and_observation() {
    let previous = StatisticsTimes::from([statistics_time("unchanged", CHANGED)]);
    let later = "2026-03-04T12:00:00.000000001+02:00";
    let current = StatisticsTimes::from([
        statistics_time("at_scan", START),
        statistics_time("updated", later),
        statistics_time("unchanged", "2026-03-04T12:05:00+02:00"),
    ]);
    let retained = statistics_changes::<()>(current, &previous, HistoryStart::PreviousScan(START));
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].at, later);
}

#[test]
fn one_table_clock_cannot_assign_the_same_instant_to_two_possible_changes() {
    let recorded = ChangeEvent::<()>::new(EventKind::Table, EventSource::Database, "orders", CHANGED, "altered")
        .table(EventTable::new("shop", "orders"))
        .action(EventAction::Changed);
    let inferred = |name| {
        ChangeEvent::<()>::new(EventKind::Index, EventSource::Scans, name, END, "created")
            .between(START)
            .table(EventTable::new("shop", "orders"))
            .object(name)
            .action(EventAction::Created)
    };
    let mut both = [inferred("orders_pk"), inferred("orders_search")];
    let before = both.clone();
    assert!(date_scan_events(&recorded, recorded.start(), &mut both));
    assert_eq!(both, before);
    assert!(date_scan_events(&recorded, recorded.start(), &mut both[..1]));
    let dated = &both[0];
    assert_eq!(dated.source, EventSource::Database);
    assert_eq!(dated.at, CHANGED);
    assert!(dated.after.is_none());
    assert_eq!(dated.id, before[0].id.replace(END, CHANGED));
    assert_eq!(both[1], before[1]);
}

#[test]
fn a_trigger_clock_does_not_match_another_raw_name_with_the_same_suffix() {
    let table = EventTable::new("shop", "orders");
    let recorded = ChangeEvent::<()>::new(EventKind::Code, EventSource::Database, "shop.audit", CHANGED, "created")
        .table(table.clone())
        .object("audit")
        .action(EventAction::Created);
    let mut inferred =
        [object_change(EventKind::Code, (START, END), table, "other.audit", "created".into(), EventAction::Created)];
    let before = inferred.clone();
    assert!(!date_scan_events(&recorded, recorded.start(), &mut inferred));
    assert_eq!(inferred, before);
}

#[test]
fn one_settings_reload_dates_all_matching_settings_and_keeps_each_identity() {
    let reload = ChangeEvent::<()>::new(EventKind::Setting, EventSource::Database, "reload", CHANGED, "reload");
    let inferred = |name| {
        ChangeEvent::<()>::new(EventKind::Setting, EventSource::Scans, name, END, "setting").between(START).object(name)
    };
    let mut settings = [inferred("pool_size"), inferred("cache_size")];
    assert!(date_scan_events(&reload, reload.start(), &mut settings));
    for change in &settings {
        assert_eq!(change.source, EventSource::Database);
        assert_eq!(change.at, CHANGED);
        assert!(change.after.is_none());
        assert!(change.id.ends_with(CHANGED));
    }
    assert_ne!(settings[0].id, settings[1].id);
}

#[test]
fn setting_text_trims_redundant_trailing_zeros() {
    assert_eq!(setting_text("10.000000"), "10");
    assert_eq!(setting_text("0.5000"), "0.5");
    assert_eq!(setting_text("-2.00"), "-2");
    assert_eq!(setting_text("1.2.3"), "1.2.3");
    assert_eq!(setting_text(" on "), "on");
}

#[test]
fn describe_trigger_events_expands_dml_codes() {
    assert_eq!(describe_trigger_events("IUD"), "INSERT OR UPDATE OR DELETE");
    assert_eq!(describe_trigger_events("iu"), "INSERT OR UPDATE");
    assert_eq!(describe_trigger_events("custom"), "custom");
    assert_eq!(describe_trigger_events("TRUNCATE"), "TRUNCATE");
    assert_eq!(describe_trigger_events("ALTER"), "ALTER");
}

const DAY_BEFORE: &str = "2026-10-10T12:00:00Z";

/// An engine whose statement statistics say exactly when they were reset.
static DATES_RESETS: Profile = Profile {
    reporting: &ReportingProfile { workload_window_start_is_exact_reset: true, ..*PROFILE.reporting },
    ..PROFILE
};

/// Two tables with two indexes each.
fn shop() -> ScanFixture {
    ["orders", "lines"].into_iter().fold(ScanFixture::healthy(), |scan, table| {
        scan.table(table, |row| {
            row.storage = Some(TableStorage { options: vec!["trigger=audit:IU".into()], ..Default::default() });
        })
        .column(table, "id", "bigint")
        .column(table, "note", "text")
        .index(table, "by_id", &["id"], |_| {})
        .index(table, "by_note", &["note"], |_| {})
    })
}

struct Compared {
    previous_at: &'static str,
    same_database: bool,
    profile: &'static Profile,
}

const NEXT_DAY: Compared = Compared { previous_at: DAY_BEFORE, same_database: true, profile: &DATES_RESETS };

impl Compared {
    fn events(
        &self,
        before: Option<ScanFixture>,
        after: ScanFixture,
        recorded: Vec<ChangeEvent<()>>,
    ) -> Vec<ChangeEvent<()>> {
        let before = before
            .map(|before| before.with(|fields| fields.taken_at = UtcInstant::parse(self.previous_at).unwrap()).admit());
        let after = after.admit();
        let before = before.as_ref().map(|scan| snapshot(scan.base()));
        let after_view = snapshot(after.base());
        diff(
            HistoryDiffInput {
                previous: before.as_ref(),
                current: &after_view,
                same_database: self.same_database,
                profile: self.profile,
                grammar: PROFILE.grammar,
                non_config_settings: &["track_costs"],
            },
            recorded,
            after.base().fields().workload.as_ref(),
        )
    }

    /// What changed, as "kind action subject".
    fn told(&self, before: ScanFixture, after: ScanFixture) -> Vec<String> {
        self.events(Some(before), after, vec![]).iter().map(told).collect()
    }
}

fn snapshot(base: &culprit_model::SnapshotBase) -> HistorySnapshot<'_> {
    let fields = base.fields();
    HistorySnapshot {
        taken_at: fields.taken_at.as_str(),
        product: &fields.server.product,
        version: &fields.server.version,
        started_at: fields.server.started_at.as_deref(),
        has_index_usage: fields.server.capabilities.contains(&culprit_model::Capability::IndexUsage),
        counted_from: CountedFrom::shared(fields.tables.iter().map(|table| table.counted_from.as_ref())),
        catalog: Catalog::new(
            fields.tables.iter(),
            fields.indexes.iter().map(|index| SearchIndex::from_catalog(index, KeyLayout::Ordered)),
            CatalogRows {
                columns: &fields.columns,
                foreign_keys: &fields.foreign_keys,
                constraints: &fields.constraints,
                settings: &fields.settings,
                sources: &fields.sources,
            },
        ),
        statistics: &fields.statistics,
        workload_start: fields.workload.as_ref().and_then(|workload| workload.window_start.as_deref()),
    }
}

fn told(event: &ChangeEvent<()>) -> String {
    let action = event.action.map(|action| format!(" {action:?}")).unwrap_or_default();
    let table = event.table.as_ref().map(|table| format!(" {}", table.qualified())).unwrap_or_default();
    let object = event.object.as_ref().map(|object| format!(" {object}")).unwrap_or_default();
    format!("{:?}{action}{table}{object}", event.kind)
}

fn between_scans(change: impl FnOnce(ScanFixture) -> ScanFixture) -> Vec<String> {
    NEXT_DAY.told(shop(), change(shop()))
}

fn details(change: impl FnOnce(ScanFixture) -> ScanFixture) -> String {
    let events = NEXT_DAY.events(Some(shop()), change(shop()), vec![]);
    events.iter().filter_map(|event| event.detail.as_ref()).map(|detail| detail.text()).collect::<Vec<_>>().join("; ")
}

#[test]
fn two_equal_scans_tell_nothing() {
    assert!(between_scans(|scan| scan).is_empty());
}

/// Two scans are compared when they read one database at two times.
#[test]
fn only_an_earlier_scan_of_the_same_database_is_compared() {
    let created = |compared: Compared| {
        let told = compared.told(shop(), shop().table("bills", |_| {}));
        told.iter().filter(|event| *event == "Table Created app.bills").count()
    };
    assert_eq!(created(NEXT_DAY), 1);
    assert_eq!(created(Compared { same_database: false, ..NEXT_DAY }), 0);
    assert_eq!(created(Compared { previous_at: ScanFixture::TAKEN_AT, ..NEXT_DAY }), 0);
}

#[test]
fn a_table_that_came_or_went_is_told() {
    assert_eq!(between_scans(|scan| scan.table("bills", |_| {})), ["Table Created app.bills"]);
    let gone = between_scans(|scan| scan.with(|fields| fields.tables.retain(|table| table.name != "lines")));
    assert_eq!(gone, ["Table Dropped app.lines"], "its indexes and columns went with it");
}

/// A scan that lost most tables read less. Nobody dropped them.
#[test]
fn a_scan_that_lost_most_tables_says_nothing_about_them() {
    let dropped = |tables: usize, gone: usize| {
        let scan =
            |from: usize| (from..tables).fold(ScanFixture::healthy(), |scan, at| scan.table(&format!("t{at}"), |_| {}));
        let told = NEXT_DAY.told(scan(0), scan(gone));
        let named = told.iter().any(|event| event == "NotCompared tables");
        assert!(named || told.iter().all(|event| event.starts_with("Table Dropped")));
        if named { 0 } else { told.len() }
    };
    assert_eq!(dropped(21, 10), 10);
    assert_eq!(dropped(21, 11), 0);
    assert_eq!(dropped(22, 11), 11);
    assert_eq!(dropped(20, 19), 19, "few tables can go in one release");
    assert_eq!(dropped(3, 3), 0, "no table was read");
}

/// A list that one scan didn't read says nothing about what came or went. The timeline names it once, where it was lost
/// and where it came back.
#[test]
fn a_list_that_one_scan_did_not_read_is_named_instead_of_compared() {
    let whole = || {
        shop().foreign_key("lines", "id", "orders", |_| {}).setting("jobs", "1").with(|fields| {
            fields.constraints.push(ConstraintIssue {
                schema: "app".into(),
                table: "orders".into(),
                name: "paid_later".into(),
                kind: ConstraintKind::Check,
                disabled: true,
                inheritance_child: false,
            });
        })
    };
    type Clear = fn(&mut culprit_model::SnapshotBaseFields);
    let lists: [(&'static str, Clear); 7] = [
        (sources::TABLES, |fields| fields.tables.clear()),
        (sources::COLUMNS, |fields| fields.columns.clear()),
        (sources::INDEXES, |fields| fields.indexes.clear()),
        (sources::FOREIGN_KEYS, |fields| fields.foreign_keys.clear()),
        (sources::CONSTRAINTS, |fields| fields.constraints.clear()),
        (sources::TRIGGERS, |fields| fields.tables.iter_mut().for_each(|table| table.storage = None)),
        (sources::SETTINGS, |fields| fields.settings.clear()),
    ];
    for (name, clear) in lists {
        let unread = || whole().with(clear).source(name, SourceState::Unavailable);
        let named = [format!("NotCompared {name}")];
        assert_eq!(NEXT_DAY.told(whole(), unread()), named);
        assert_eq!(NEXT_DAY.told(unread(), whole()), named);
        assert_eq!(NEXT_DAY.told(unread(), unread()), [""; 0], "the first scan without it already said so");
    }
}

/// A list read in part proves what it has, not what it lacks. Two such lists show the same part.
#[test]
fn a_list_read_in_part_does_not_show_what_came_or_went() {
    let more = || shop().index("orders", "by_day", &["day"], |_| {});
    let part = |scan: ScanFixture| scan.source(sources::INDEXES, SourceState::Partial);
    assert_eq!(NEXT_DAY.told(more(), part(shop())), ["NotCompared indexes"]);
    assert_eq!(NEXT_DAY.told(part(shop()), more()), ["NotCompared indexes"]);
    assert_eq!(NEXT_DAY.told(shop(), part(more())), ["Index Created app.orders by_day", "NotCompared indexes"]);
    assert_eq!(NEXT_DAY.told(part(more()), part(shop())), ["Index Dropped app.orders by_day"]);
    let uncounted = shop().with(|fields| fields.indexes[0].reads = None);
    assert_eq!(NEXT_DAY.told(shop(), part(uncounted)), ["NotCompared indexes"], "one counter couldn't be read");
}

/// A list that was cut at its limit can't show that a later row is gone. When both were cut, a new row pushes another one
/// out, and a row that went lets another one in.
#[test]
fn a_list_that_was_cut_shows_no_row_as_gone_or_new() {
    let issue = |table: &str| ConstraintIssue {
        schema: "app".into(),
        table: table.into(),
        name: format!("{table}_paid"),
        kind: ConstraintKind::Check,
        disabled: false,
        inheritance_child: false,
    };
    let whole = || {
        shop()
            .foreign_key("orders", "note", "lines", |_| {})
            .foreign_key("lines", "id", "orders", |_| {})
            .with(|fields| fields.constraints.extend([issue("orders"), issue("lines")]))
    };
    // The columns are cut between two tables.
    type Cut = fn(&mut culprit_model::SnapshotBaseFields);
    let without_the_last: [(&'static str, Cut); 5] = [
        (sources::TABLES, |fields| drop(fields.tables.pop())),
        (sources::COLUMNS, |fields| fields.columns.retain(|column| column.table != "lines")),
        (sources::INDEXES, |fields| drop(fields.indexes.pop())),
        (sources::FOREIGN_KEYS, |fields| drop(fields.foreign_keys.pop())),
        (sources::CONSTRAINTS, |fields| drop(fields.constraints.pop())),
    ];
    for (name, cut) in without_the_last {
        let cut = || whole().with(cut).source(name, SourceState::Partial);
        for told in [NEXT_DAY.told(whole(), cut()), NEXT_DAY.told(cut(), whole())] {
            assert!(told.contains(&format!("NotCompared {name}")), "{told:?}");
            assert!(told.iter().all(|event| event.starts_with("NotCompared")), "{told:?}");
        }
    }
    let without_the_first: [(&'static str, Cut); 3] = [
        (sources::COLUMNS, |fields| fields.columns.retain(|column| column.table != "orders")),
        (sources::FOREIGN_KEYS, |fields| drop(fields.foreign_keys.remove(0))),
        (sources::CONSTRAINTS, |fields| drop(fields.constraints.remove(0))),
    ];
    for (name, other) in without_the_first {
        let (_, last) = without_the_last[without_the_last.iter().position(|(list, _)| *list == name).unwrap()];
        let cut = |cut: Cut| whole().with(cut).source(name, SourceState::Partial);
        assert_eq!(NEXT_DAY.told(cut(last), cut(other)), [""; 0], "{name}");
        assert_eq!(NEXT_DAY.told(cut(other), cut(last)), [""; 0], "{name}");
    }
    let columns = |scan: ScanFixture| scan.source(sources::COLUMNS, SourceState::Partial);
    let dropped = columns(whole().with(|fields| drop(fields.columns.remove(1))));
    assert_eq!(NEXT_DAY.told(columns(whole()), dropped), ["Table Changed app.orders"], "a table is there as a whole");
}

/// A read of recorded changes that failed is told for the time between the two scans, whenever it happened.
#[test]
fn a_failed_read_of_recorded_changes_is_dated_between_the_scans() {
    let failed = ChangeEvent::new(EventKind::NotCompared, EventSource::Database, "routines", CHANGED, "unread");
    let events = NEXT_DAY.events(Some(shop()), shop(), vec![failed]);
    let [event] = events.as_slice() else { panic!("{events:?}") };
    assert_eq!((event.after.as_deref(), event.at.as_str()), (Some(DAY_BEFORE), ScanFixture::TAKEN_AT));
    assert_eq!(event.id, format!("not-compared:routines:{}", ScanFixture::TAKEN_AT));
}

/// A scan compares the settings itself. When one was set only dates a change that it saw.
#[test]
fn a_changed_setting_says_whether_the_server_dates_it() {
    let events = |changed: usize, recorded: Vec<ChangeEvent<()>>| {
        let scan = |value| (0..changed).fold(shop(), |scan, at| scan.setting(&format!("s{at:02}"), value));
        let unread = ChangeEvent::new(EventKind::NotCompared, EventSource::Database, "settings", CHANGED, "unread");
        let gap = unread.object("settings").detail("it was reset");
        let recorded = std::iter::once(gap).chain(recorded).collect();
        NEXT_DAY.events(Some(scan("1")), scan("2"), recorded)
    };
    let told = |events: &[ChangeEvent<()>]| -> Vec<_> {
        let detail = |event: &ChangeEvent<()>| event.detail.as_ref().map(|detail| detail.text().to_string());
        events.iter().map(|event| (told(event), detail(event).unwrap_or_default())).collect()
    };
    assert!(events(0, vec![]).is_empty(), "no setting changed");
    let undated = "The value differs from the last scan, but it isn't known when it was changed: it was reset";
    let [first, second] = ["Setting Changed s00", "Setting Changed s01"].map(String::from);
    assert_eq!(told(&events(2, vec![])), [(first.clone(), undated.to_string()), (second.clone(), undated.to_string())]);
    let set = |name| recorded(EventKind::Setting, Some(EventAction::Changed), "2026-10-11T03:00:00Z", name);
    let one_dated = told(&events(2, vec![set(Some("s00"))]));
    assert_eq!(
        one_dated,
        [(second, undated.to_string()), (first, "Changed for the whole server at this time.".to_string())]
    );
    let reloaded = events(1, vec![set(None)]);
    assert!(reloaded[0].source == EventSource::Database && reloaded[0].detail.is_none(), "a reload isn't a SET");
    let many = events(MAX_SETTINGS + 1, vec![]);
    let kinds: Vec<_> = many.iter().map(|event| event.kind).collect();
    assert_eq!(kinds, [EventKind::Setting, EventKind::NotCompared], "one sentence for all has no room for it");
    let of_routines = ChangeEvent::new(EventKind::NotCompared, EventSource::Database, "routines", CHANGED, "unread");
    let others = NEXT_DAY.events(Some(shop().setting("jobs", "1")), shop().setting("jobs", "2"), vec![of_routines]);
    assert!(others.len() == 2 && others.iter().all(|event| event.detail.is_none()));
}

#[test]
fn a_changed_column_is_told_with_its_table() {
    let changed =
        |change: fn(&mut Vec<ColumnInfo>)| between_scans(|scan| scan.with(|fields| change(&mut fields.columns)));
    let one = ["Table Changed app.orders"];
    assert_eq!(changed(|columns| columns[1].data_type = "varchar(20)".into()), one);
    assert_eq!(changed(|columns| columns[1].nullable = true), one);
    assert_eq!(changed(|columns| columns[1].name = "remark".into()), one);
    assert!(changed(|columns| (columns[1].name, columns[1].data_type) = ("NOTE".into(), "TEXT".into())).is_empty());
    assert!(changed(Vec::clear).is_empty(), "the columns weren't read");
    let added = details(|scan| scan.column("orders", "paid", "date").with(|fields| fields.columns[0].nullable = true));
    assert!(added.contains("paid") && added.contains("id bigint NOT NULL → bigint"), "{added}");
}

/// The same definition under a new name is one renamed index.
#[test]
fn an_index_is_created_dropped_renamed_or_redefined() {
    let changed =
        |change: fn(&mut Vec<IndexStat>)| between_scans(|scan| scan.with(|fields| change(&mut fields.indexes)));
    assert_eq!(changed(|indexes| indexes[1].name = "by_remark".into()), ["Index Changed app.orders by_remark"]);
    let dropped = changed(|indexes| drop(indexes.remove(1)));
    assert_eq!(dropped, ["Index Dropped app.orders by_note"]);
    let replaced = changed(|indexes| {
        (indexes[1].name, indexes[1].columns) = ("by_both".into(), vec!["note".into(), "id".into()]);
    });
    assert_eq!(replaced, ["Index Created app.orders by_both", "Index Dropped app.orders by_note"]);
    let moved = changed(|indexes| (indexes[1].table, indexes[1].name) = ("lines".into(), "moved".into()));
    assert_eq!(moved, ["Index Created app.lines moved", "Index Dropped app.orders by_note"], "on another table");
    assert_eq!(changed(|indexes| indexes[1].is_unique = true), ["Index Changed app.orders by_note"]);
    assert_eq!(changed(|indexes| indexes[1].is_disabled = true), ["Index Dropped app.orders by_note"]);
    assert_eq!(changed(Vec::clear).len(), 4, "the scan read the tables, so it would have read their indexes");
    let enabled = NEXT_DAY.told(shop().with(|fields| fields.indexes[1].is_disabled = true), shop());
    assert_eq!(enabled, ["Index Created app.orders by_note"]);
    let all = NEXT_DAY.told(shop().with(|fields| fields.indexes.clear()), shop());
    assert_eq!(all.len(), 4);
}

#[test]
fn an_index_is_described_by_its_definition() {
    let index = |change: fn(&mut IndexStat)| {
        let scan = shop().with(|fields| change(&mut fields.indexes[1])).admit();
        describe(&scan.base().fields().indexes[1])
    };
    assert_eq!(index(|_| {}), "(note)");
    assert_eq!(index(|index| index.definition = Some(String::new())), "(note)");
    assert_eq!(index(|index| index.definition = Some("INDEX by_note".into())), "INDEX by_note");
    assert_eq!(index(|index| index.include = vec!["id".into(), "paid".into()]), "(note) INCLUDE (id, paid)");
    let filtered = index(|index| (index.is_unique, index.filter) = (true, Some("id > 5".into())));
    assert_eq!(filtered, "UNIQUE (note) WHERE id > 5");
}

#[test]
fn a_foreign_key_that_came_went_or_changed_its_rule_is_told() {
    let key = |rule: Option<&'static str>| {
        move |scan: ScanFixture| scan.foreign_key("lines", "id", "orders", |key| key.delete_rule = rule.map(Into::into))
    };
    let told = |before: Option<Option<&'static str>>, after: Option<Option<&'static str>>| {
        let scan = |rule: Option<Option<&'static str>>| match rule {
            Some(rule) => key(rule)(shop()),
            None => shop(),
        };
        NEXT_DAY.told(scan(before), scan(after))
    };
    assert_eq!(told(None, Some(None)), ["Table Created app.lines fk_lines_id"]);
    assert_eq!(told(Some(None), None), ["Table Dropped app.lines fk_lines_id"]);
    assert_eq!(told(Some(Some("cascade")), Some(Some("NO ACTION"))), ["Table Changed app.lines fk_lines_id"]);
    assert!(told(Some(Some("cascade")), Some(Some("CASCADE"))).is_empty());
    assert!(told(Some(None), Some(Some("CASCADE"))).is_empty(), "an earlier scan didn't read the rule");
    let unread = NEXT_DAY.told(shop().unread(sources::FOREIGN_KEYS), key(None)(shop()));
    assert_eq!(unread, ["NotCompared foreign_keys"], "the earlier scan didn't read the keys");
    let unread = NEXT_DAY.told(key(None)(shop()), shop().unread(sources::FOREIGN_KEYS));
    assert_eq!(unread, ["NotCompared foreign_keys"], "this scan didn't read the keys");
    let described = |rule| details(key(rule));
    assert_eq!(described(Some("cascade")), "(id) REFERENCES app.orders(id) ON DELETE CASCADE");
    assert_eq!(described(Some("")), "(id) REFERENCES app.orders(id)");
}

#[test]
fn a_constraint_that_stopped_or_started_checking_is_told() {
    let issue = |disabled| ConstraintIssue {
        schema: "app".into(),
        table: "orders".into(),
        name: "paid_later".into(),
        kind: ConstraintKind::Check,
        disabled,
        inheritance_child: false,
    };
    let scan = |state: Option<bool>| {
        shop()
            .with(|fields| fields.constraints.extend(state.map(issue)))
            .source("constraints", state.map_or(SourceState::Empty, |_| SourceState::Collected))
    };
    let told = |before, after| NEXT_DAY.told(scan(before), scan(after)).len();
    assert_eq!((told(None, Some(true)), told(Some(true), None), told(Some(true), Some(false))), (1, 1, 1));
    assert_eq!((told(Some(true), Some(true)), told(Some(false), Some(false))), (0, 0));
    let detail = |before, after| {
        let events = NEXT_DAY.events(Some(scan(before)), scan(after), vec![]);
        events[0].detail.as_ref().unwrap().text().to_owned()
    };
    assert_ne!(detail(Some(true), None), detail(Some(false), None));
    assert_ne!(detail(Some(true), Some(false)), detail(Some(false), Some(true)));
    let unread = NEXT_DAY.told(shop().unread("constraints"), scan(Some(true)));
    assert_eq!(unread, ["NotCompared constraints"], "the earlier scan didn't read the constraints");
    let unread = NEXT_DAY.told(scan(Some(true)), shop().unread("constraints"));
    assert_eq!(unread, ["NotCompared constraints"], "this scan didn't read the constraints");
}

#[test]
fn a_trigger_that_came_went_or_fires_on_something_else_is_told() {
    let told = |options: &[&str]| {
        let options: Vec<String> = options.iter().map(|&option| option.into()).collect();
        between_scans(|scan| scan.with(|fields| fields.tables[0].storage.as_mut().unwrap().options = options))
    };
    assert_eq!(told(&["trigger=audit:IUD"]), ["Code Changed app.orders audit"]);
    assert_eq!(told(&["trigger=audit:"]), [""; 0], "what it fires on wasn't read");
    assert_eq!(told(&[]), ["Code Dropped app.orders audit"]);
    assert_eq!(told(&["trigger=audit:iu", "trigger=sync:D"]), ["Code Created app.orders sync"]);
}

#[test]
fn many_changed_settings_are_told_as_one() {
    let told = |changed: usize| {
        let scan = |value: &str| (0..changed).fold(shop(), |scan, at| scan.setting(&format!("s{at:02}"), value));
        NEXT_DAY.told(scan("1"), scan("2"))
    };
    assert_eq!(told(12).len(), 12);
    assert_eq!(told(13), ["Setting Changed"]);
    let measured = NEXT_DAY.told(shop().setting("Track_Costs", "on"), shop().setting("track_costs", "off"));
    assert!(measured.is_empty(), "a switch that Culprit itself needs isn't configuration");
}

#[test]
fn a_number_loses_only_the_zeros_after_its_point() {
    for (value, text) in [(".50", ".50"), ("1.5x", "1.5x"), ("x.50", "x.50"), ("-1.50", "-1.5"), ("100", "100")] {
        assert_eq!(setting_text(value), text);
    }
}

/// The restart that an upgrade needs says when it happened.
#[test]
fn an_upgrade_is_dated_by_its_restart() {
    let upgraded = |started: &'static str| {
        let after = shop().with(|fields| {
            (fields.server.version, fields.server.started_at) = ("21.0".into(), Some(started.into()));
        });
        let events = NEXT_DAY.events(Some(shop()), after, vec![]);
        let version = events.iter().find(|event| event.kind == EventKind::Version).unwrap();
        assert_eq!(version.after.is_none(), version.source == EventSource::Database);
        (version.at.clone(), version.source)
    };
    let restarted = "2026-10-11T03:00:00Z";
    assert_eq!(upgraded(restarted), (restarted.into(), EventSource::Database));
    assert_eq!(upgraded(ScanFixture::WINDOW_START), (ScanFixture::TAKEN_AT.into(), EventSource::Scans));
}

/// A start time that is worked out from an uptime moves a little from scan to scan.
#[test]
fn a_restart_is_told_when_the_start_moved() {
    let restarted = |before: Option<&'static str>, after: Option<&'static str>| {
        let scan =
            |started: Option<&'static str>| shop().with(|fields| fields.server.started_at = started.map(Into::into));
        let events = NEXT_DAY.events(Some(scan(before)), scan(after), vec![]);
        events.iter().any(|event| event.kind == EventKind::Restart)
    };
    let morning = Some("2026-10-11T03:00:00Z");
    assert!(restarted(Some(ScanFixture::WINDOW_START), morning) && restarted(None, morning));
    assert!(!restarted(None, Some(ScanFixture::WINDOW_START)), "it ran before the last scan");
    assert!(!restarted(Some("2026-10-11T03:02:00Z"), morning) && restarted(Some("2026-10-11T03:02:01Z"), morning));
    assert!(!restarted(morning, None));
    let title = |before: Option<ScanFixture>| {
        let events =
            NEXT_DAY.events(before, shop().with(|fields| fields.server.started_at = morning.map(Into::into)), vec![]);
        events.iter().find(|event| event.kind == EventKind::Restart).unwrap().title.text().to_owned()
    };
    assert_eq!(title(Some(shop())), t!("engine.history.restarted"));
    assert_eq!(title(None), t!("engine.history.started"), "nothing says what ran before");

    let first = |started: &'static str| {
        let scan = shop().with(|fields| fields.server.started_at = Some(started.into()));
        NEXT_DAY.events(None, scan, vec![]).len()
    };
    assert_eq!(first("2026-09-11T12:00:01Z"), 1, "the first scan looks back 30 days");
    assert_eq!(first("2026-09-11T12:00:00Z"), 0);
}

/// Usage counters that count less than before started over, for one table or for the whole database.
#[test]
fn usage_counters_that_started_over_are_told() {
    let reset = |change: fn(&mut culprit_model::SnapshotBaseFields)| between_scans(|scan| scan.with(change));
    let whole = ["StatsReset index usage"];
    let orders = ["StatsReset app.orders index usage"];
    assert_eq!(reset(|fields| fields.indexes.iter_mut().for_each(|index| index.reads = Some(0.0))), whole);
    assert_eq!(reset(|fields| fields.indexes[..3].iter_mut().for_each(|index| index.reads = Some(0.0))), whole);
    let half = reset(|fields| fields.indexes[..2].iter_mut().for_each(|index| index.reads = Some(0.0)));
    assert_eq!(half, orders, "half of the indexes isn't most of them");
    assert_eq!(reset(|fields| fields.indexes[0].reads = Some(999.4)), orders);
    assert!(reset(|fields| fields.indexes[0].reads = Some(999.5)).is_empty(), "a rounded count");
    assert_eq!(reset(|fields| fields.indexes[0].reads = None), orders, "its row went with the counters");
    assert_eq!(reset(|fields| fields.tables[0].inserts = None), [""; 0]);
    let uncounted = |before: bool, after: bool| {
        let started_over = shop().with(|fields| fields.indexes.iter_mut().for_each(|index| index.reads = Some(0.0)));
        let (before_scan, after_scan) = (shop().admit(), started_over.admit());
        let mut scans = [snapshot(before_scan.base()), snapshot(after_scan.base())];
        (scans[0].has_index_usage, scans[1].has_index_usage) = (before, after);
        let mut events = Vec::<ChangeEvent<()>>::new();
        usage_reset(&scans[0], &scans[1], (DAY_BEFORE, ScanFixture::TAKEN_AT), &mut events);
        events.len()
    };
    assert_eq!((uncounted(true, true), uncounted(true, false), uncounted(false, true)), (1, 0, 0));

    let counted = |change: fn(&mut culprit_model::SnapshotBaseFields)| {
        let before = shop().with(|fields| {
            fields.tables[0].inserts = Some(10.0);
            fields.indexes[0].writes = Some(10.0);
        });
        let after = before.clone().with(change);
        NEXT_DAY.told(before, after)
    };
    assert_eq!(counted(|fields| fields.tables[0].inserts = Some(9.4)), orders);
    assert!(counted(|fields| fields.tables[0].inserts = Some(9.5)).is_empty());
    assert!(counted(|fields| fields.tables[0].inserts = None).is_empty());
    assert_eq!(counted(|fields| fields.indexes[0].writes = Some(9.0)), orders);
}

/// Fewer than four counted indexes can't speak for the database, and an index that never counted says nothing.
#[test]
fn a_few_counters_speak_only_for_their_tables() {
    let told = |indexes: usize| {
        let before = shop().with(|fields| fields.indexes.truncate(indexes));
        let after = before.clone().with(|fields| fields.indexes.iter_mut().for_each(|index| index.reads = Some(0.0)));
        NEXT_DAY.told(before, after)
    };
    assert_eq!(told(4), ["StatsReset index usage"]);
    assert_eq!(told(3), ["StatsReset app.lines index usage", "StatsReset app.orders index usage"]);
    let never = shop().with(|fields| {
        for index in &mut fields.indexes {
            (index.reads, index.writes, index.seeks, index.scans, index.lookups) = (Some(0.0), None, None, None, None);
        }
    });
    let emptied = never.clone().with(|fields| fields.indexes.iter_mut().for_each(|index| index.reads = None));
    assert!(NEXT_DAY.told(never, emptied).is_empty());
}

/// What the server already says about its counters needs no guess.
#[test]
fn a_restart_or_a_dated_reset_explains_counters_that_started_over() {
    let told = |change: fn(&mut culprit_model::SnapshotBaseFields)| {
        let after = shop().with(|fields| {
            fields.indexes.iter_mut().for_each(|index| index.reads = Some(0.0));
            change(fields);
        });
        let events = NEXT_DAY.events(Some(shop()), after, vec![]);
        events.iter().any(|event| event.object.as_deref() == Some(USAGE))
    };
    assert!(told(|_| {}));
    assert!(told(|fields| fields.server.started_at = Some("2026-10-01T12:02:00Z".into())));
    assert!(!told(|fields| fields.server.started_at = Some("2026-10-01T12:02:01Z".into())));
    let started_over = |at: &str, proof| {
        let from = Some(CountedFrom { at: UtcInstant::parse(at).unwrap(), proof });
        let after = shop().with(|fields| {
            fields.indexes.iter_mut().for_each(|index| index.reads = Some(0.0));
            fields.tables.iter_mut().for_each(|table| table.counted_from.clone_from(&from));
        });
        let events = NEXT_DAY.events(Some(shop()), after, vec![]);
        events.into_iter().map(|event| (event.source, event.at)).collect::<Vec<_>>()
    };
    use CounterStart::{ServerStart, StatisticsReset};
    let seen_by_scans = [(EventSource::Scans, ScanFixture::TAKEN_AT.to_owned())];
    assert_eq!(started_over("2026-10-10T12:02:00Z", StatisticsReset), seen_by_scans);
    let reset = "2026-10-10T12:02:01Z";
    assert_eq!(started_over(reset, StatisticsReset), [(EventSource::Database, reset.to_owned())]);
    assert_eq!(started_over(reset, ServerStart), [], "a restart is an event of its own");
    let unread = NEXT_DAY.events(Some(shop()), shop(), vec![]);
    assert!(unread.is_empty());
}

/// Statement statistics that say when they were reset date their own event.
#[test]
fn a_reset_of_statement_statistics_is_dated_by_the_source() {
    let told = |reset: &'static str, profile: &'static Profile, change: fn(&mut Workload)| {
        let after = shop().workload(|workload| {
            workload.windowed = false;
            workload.window_start = Some(reset.into());
            change(workload);
        });
        let before = shop().workload(|workload| workload.window_start = Some("2026-10-11T02:00:00Z".into()));
        let events = Compared { profile, ..NEXT_DAY }.events(Some(before), after, vec![]);
        events.iter().any(|event| event.kind == EventKind::StatsReset)
    };
    let morning = "2026-10-11T03:00:00Z";
    assert!(told(morning, &DATES_RESETS, |_| {}));
    assert!(!told(morning, &PROFILE, |_| {}), "the start is only an estimate");
    assert!(!told(morning, &DATES_RESETS, |workload| workload.windowed = true));
    assert!(!told(DAY_BEFORE, &DATES_RESETS, |_| {}), "the last scan already saw it");
    assert!(!told("2026-10-11T02:02:00Z", &DATES_RESETS, |_| {}), "the same reset");
    assert!(told("2026-10-11T02:02:01Z", &DATES_RESETS, |_| {}));

    let restarted = |started: &'static str| {
        let after = shop()
            .workload(|workload| (workload.windowed, workload.window_start) = (false, Some(morning.into())))
            .with(|fields| fields.server.started_at = Some(started.into()));
        let events = NEXT_DAY.events(Some(shop()), after, vec![]);
        events.iter().any(|event| event.kind == EventKind::StatsReset)
    };
    assert!(!restarted("2026-10-11T03:02:00Z"), "the restart already says it");
    assert!(restarted("2026-10-11T03:02:01Z"));
}

/// Fresh statistics can change a plan, so they are told for the tables that statements read.
#[test]
fn fresh_statistics_are_told_for_tables_in_use() {
    let told = |text: &str| {
        let after = shop().query("q", text, |_| {}).with(|fields| {
            fields.tables.iter_mut().for_each(|table| table.last_analyze = Some("2026-10-11T03:00:00Z".into()));
        });
        NEXT_DAY.told(shop(), after)
    };
    assert_eq!(told("SELECT id FROM app.orders"), ["Statistics app.orders"]);
    assert_eq!(told("SELECT id FROM orders"), ["Statistics app.orders"]);
    assert_eq!(told("SELECT id FROM archive.orders"), [""; 0]);
    assert_eq!(told("SELECT 1"), [""; 0]);

    let at = |analyzed: &str, updated: &str| {
        let after = shop().query("q", "SELECT id FROM app.orders", |_| {}).with(|fields| {
            fields.tables[0].last_analyze = Some(analyzed.into());
            fields.statistics.push(StatisticsInfo {
                schema: "app".into(),
                table: "orders".into(),
                name: "s".into(),
                last_updated: Some(updated.into()),
                rows: None,
                rows_sampled: None,
                modifications: None,
                auto_created: true,
            });
        });
        NEXT_DAY.events(Some(shop()), after, vec![])[0].at.clone()
    };
    let (early, late) = ("2026-10-11T03:00:00Z", "2026-10-11T04:00:00Z");
    assert_eq!((at(early, late).as_str(), at(late, early).as_str()), (late, late));
}

fn recorded(kind: EventKind, action: Option<EventAction>, at: &str, object: Option<&str>) -> ChangeEvent<()> {
    let mut event = ChangeEvent::new(kind, EventSource::Database, "recorded", at, "recorded");
    event.action = action;
    event.object = object.map(Into::into);
    if kind != EventKind::Setting {
        event = event.table(EventTable::new("app", "orders"));
    }
    event
}

/// What the database recorded dates the change that two scans saw.
#[test]
fn a_recorded_change_dates_the_one_between_the_scans() {
    use EventAction::{Changed, Created, Dropped};
    let morning = "2026-10-11T03:00:00Z";
    let dated = |after: ScanFixture, event: ChangeEvent<()>| {
        let events = NEXT_DAY.events(Some(shop()), after, vec![event]);
        events.len() == 1
            && events[0].at == morning
            && events[0].source == EventSource::Database
            && events[0].title.text() != "recorded"
    };
    let indexed = || shop().index("orders", "by_day", &["day"], |_| {});
    let index = |action, object| recorded(EventKind::Index, Some(action), morning, Some(object));
    assert!(dated(indexed(), index(Created, "BY_DAY")));
    assert!(!dated(indexed(), index(Dropped, "by_day")) && !dated(indexed(), index(Created, "other")));
    let table = |action| recorded(EventKind::Table, Some(action), morning, None);
    assert!(dated(indexed(), table(Changed)) && !dated(indexed(), table(Created)));
    let altered = || shop().column("orders", "day", "date");
    assert!(dated(altered(), table(Changed)) && !dated(altered(), table(Created)));
    let elsewhere = ChangeEvent { table: Some(EventTable::new("app", "lines")), ..table(Changed) };
    assert!(!dated(altered(), elsewhere));

    let triggered = || {
        let options = vec!["trigger=audit:IU".into(), "trigger=sync:D".into()];
        shop().with(|fields| fields.tables[0].storage.as_mut().unwrap().options = options)
    };
    let code = |action, object| recorded(EventKind::Code, Some(action), morning, Some(object));
    assert!(dated(triggered(), code(Created, "sync")) && dated(triggered(), code(Changed, "sync")));
    assert!(!dated(triggered(), code(Dropped, "sync")) && !dated(triggered(), code(Created, "audit")));

    let setting = |object| {
        let recorded = recorded(EventKind::Setting, Some(Changed), morning, object);
        let events = NEXT_DAY.events(Some(shop().setting("jobs", "1")), shop().setting("jobs", "2"), vec![recorded]);
        assert_eq!(events.len(), 1);
        events[0].at == morning
    };
    assert!(setting(None) && setting(Some("JOBS")));
    assert!(!setting(Some("other")), "a setting that kept its value isn't news");
}

/// A recorded clock and a scan's can differ by a second.
#[test]
fn a_recorded_change_fits_between_the_scans_within_a_second() {
    let inferred = |at: &str| {
        ChangeEvent::<()>::new(EventKind::Index, EventSource::Scans, "ix", at, "created")
            .between(DAY_BEFORE)
            .table(EventTable::new("app", "orders"))
            .object("ix")
            .action(EventAction::Created)
    };
    let fits = |start: f64| {
        let event = recorded(EventKind::Index, Some(EventAction::Created), DAY_BEFORE, Some("ix"));
        explains(&event, start, &inferred(ScanFixture::TAKEN_AT))
    };
    let (first, last) = (epoch(DAY_BEFORE).unwrap(), epoch(ScanFixture::TAKEN_AT).unwrap());
    assert!(fits(first - 1.0) && fits(last + 1.0));
    assert!(!fits(first - 1.1) && !fits(last + 1.1));
}

/// A recorded event belongs to the time between the scans, or to the last 30 days on a first scan.
#[test]
fn recorded_changes_outside_the_window_are_left_out() {
    let kept = |previous: Option<ScanFixture>, event| !NEXT_DAY.events(previous, shop(), vec![event]).is_empty();
    let code = |at| recorded(EventKind::Code, Some(EventAction::Changed), at, Some("proc"));
    assert!(kept(Some(shop()), code("2026-10-10T12:00:01Z")) && !kept(Some(shop()), code(DAY_BEFORE)));
    assert!(kept(Some(shop()), code("2026-10-11T12:01:00Z")), "the two clocks can differ");
    assert!(!kept(Some(shop()), code("2026-10-11T12:01:01Z")));
    let quiet = || shop().with(|fields| fields.server.started_at = None);
    let first = |at| !NEXT_DAY.events(None, quiet(), vec![code(at)]).is_empty();
    assert!(first("2026-09-11T12:00:01Z") && !first("2026-09-11T12:00:00Z"));
    let setting = |object| recorded(EventKind::Setting, None, "2026-10-11T03:00:00Z", object);
    assert!(kept(Some(shop()), setting(None)), "a reload is news");
    assert!(!kept(Some(shop()), setting(Some("jobs"))), "a session's own setting isn't");
}

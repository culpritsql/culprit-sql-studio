use super::*;
use crate::test_support::database_followup::{DATABASE, receipts, row};
use culprit_model::Counter;

const MIB: u64 = 1024 * 1024;

/// A page server, the secondary and the log storage of one database that may write 100 MiB a second.
fn component(id: u8, role: u8, limit: u64) -> HyperscaleLogComponent {
    HyperscaleLogComponent {
        database_id: "7".into(),
        database_incarnation: DATABASE.into(),
        replica_id: (role != 1).then(|| format!("{id:08}-aaaa-3333-4444-555555555555")),
        file_id: (role == 1).then(|| "3".into()),
        component_id: format!("{id:08}-2222-3333-4444-555555555555"),
        role,
        role_desc: None,
        current_max_log_rate_bps: Counter::new(limit * MIB),
        catchup_rate_bps: Counter::new(0),
        catchup_distance_bytes: Counter::new(0),
        last_reported_time_without_offset: None,
        configured_max_log_rate_bps: Some(Counter::new(100 * MIB)),
    }
}

fn answered(components: &[HyperscaleLogComponent], state: SourceState) -> Result<LogRateAnswer> {
    let rows = rows(components);
    LogRateAnswer::from_components(receipts(HYPERSCALE_LOG_COMPONENTS_SOURCE, state), borrowed(&rows))
}

fn rows(components: &[HyperscaleLogComponent]) -> Vec<(DiagnosticEvidenceRef, HyperscaleLogComponent)> {
    let reference = |(at, component): (usize, &HyperscaleLogComponent)| {
        (row(HYPERSCALE_LOG_COMPONENTS_SOURCE, component.key().unwrap(), at as u32), component.clone())
    };
    components.iter().enumerate().map(reference).collect()
}

fn borrowed(
    rows: &[(DiagnosticEvidenceRef, HyperscaleLogComponent)],
) -> impl Iterator<Item = Result<(&DiagnosticEvidenceRef, &HyperscaleLogComponent)>> {
    rows.iter().map(|(reference, component)| Ok((reference, component)))
}

/// What the incident says, one line for each sentence, and what to do.
fn said(answer: &LogRateAnswer) -> (Vec<String>, String) {
    let mut words = answer.incident_history_words().map(|message| message.render()).collect::<Vec<_>>();
    let when = words.split_off(words.len() - 2).remove(0);
    assert!(when.starts_with("The limits were read at 2020-01-01"), "{when}");
    (words, answer.retained_explanation().action.unwrap().render())
}

#[test]
fn the_component_that_allows_less_than_the_configured_rate_is_named_with_both_rates() {
    let mut behind = component(2, 1, 12);
    behind.catchup_distance_bytes = Counter::new(2048 * MIB);
    behind.catchup_rate_bps = Counter::new(24 * MIB);
    let answer = answered(&[component(1, 6, 100), behind, component(3, 4, 100)], SourceState::Collected).unwrap();
    let (words, action) = said(&answer);
    assert_eq!(
        words,
        [
            "Page server component: allows 12.0 MB/s of new log. The database may write up to 100 MB/s, so this component \
             limits the writes.",
            "It serves database file 3.",
            "It is 2.0 GB of log behind and catches up at 24.0 MB/s.",
        ]
    );
    assert!(action.starts_with("Write less log until this component has caught up"), "{action}");
    let secondary = answered(&[component(1, 4, 99)], SourceState::Collected).unwrap();
    let (words, action) = said(&secondary);
    assert_eq!(words[1], "Its replica ID is 00000001-aaaa-3333-4444-555555555555.");
    assert_eq!(words.len(), 2, "a component without distance isn't behind");
    assert!(action.starts_with("Look at that secondary"), "{action}");
}

#[test]
fn a_component_that_allows_the_configured_rate_is_not_blamed() {
    let (words, action) = said(&answered(&[component(1, 1, 100)], SourceState::Collected).unwrap());
    assert_eq!(
        words,
        ["The writes ran into the configured log rate of 100 MB/s. No Hyperscale component allowed less when Culprit \
          looked."]
    );
    assert!(action.starts_with("Write less log or spread the writes"), "{action}");
}

#[test]
fn without_the_configured_rate_the_lowest_component_stays_a_lead() {
    let mut unknown = component(1, 6, 40);
    unknown.configured_max_log_rate_bps = None;
    let (words, _) = said(&answered(&[unknown], SourceState::Partial).unwrap());
    assert!(words[0].contains("40.0 MB/s") && words[0].contains("it's unknown whether this component"), "{words:?}");
}

#[test]
fn an_answer_without_components_never_says_that_nothing_limited_the_writes() {
    let answer = answered(&[], SourceState::Empty).unwrap();
    assert_eq!(answer.limit, LogRateLimit::NotReported);
    assert!(said(&answer).0[0].contains("doesn't prove"));
    assert_eq!(answer.references().count(), 1);
    assert!(answered(&[], SourceState::Collected).is_err());
    assert!(answered(&[component(1, 1, 5)], SourceState::Empty).is_err());
}

#[test]
fn of_equal_limits_the_component_that_is_further_behind_is_named() {
    let mut behind = component(2, 1, 12);
    behind.catchup_distance_bytes = Counter::new(MIB);
    let answer = answered(&[component(1, 4, 12), behind.clone(), component(3, 6, 13)], SourceState::Collected).unwrap();
    let LogRateLimit::Component { observation, component: named, others } = &answer.limit else { panic!() };
    assert_eq!((named.as_ref(), observation.row_ordinal, *others), (&behind, 1, 1));
    assert_eq!(said(&answer).0.last().unwrap(), "1 other component allows just as little.");
}

#[test]
fn a_saved_limit_has_to_agree_with_every_component_that_can_still_be_read() {
    let all = [component(1, 6, 100), component(2, 1, 12), component(3, 4, 12)];
    let answer = answered(&all, SourceState::Collected).unwrap();
    let rows = rows(&all);
    let verify = |complete, kept: &[(DiagnosticEvidenceRef, HyperscaleLogComponent)]| {
        answer.verify_selection(complete, borrowed(kept)).is_ok()
    };
    assert!(verify(true, &rows));
    assert!(!verify(true, &rows[..1]), "a complete read can't lack the saved component");
    for kept in [0..0, 0..1, 1..2, 2..3, 0..3] {
        assert!(verify(false, &rows[kept.clone()]), "{kept:?}");
    }
    let mut lower = rows.clone();
    lower[0].1.current_max_log_rate_bps = Counter::new(1);
    assert!(!verify(false, &lower), "a lower limit was there and wasn't named");
    let mut changed = rows.clone();
    changed[1].1.catchup_rate_bps = Counter::new(7);
    assert!(!verify(false, &changed), "the saved component is another one than the archive's");
    let none = answered(&[], SourceState::Partial).unwrap();
    assert!(none.verify_selection(false, borrowed(&rows)).is_err());
    assert!(none.verify_selection(false, borrowed(&[])).is_ok());
}

#[test]
fn a_component_of_another_answer_or_database_is_refused() {
    let own = component(1, 1, 5);
    let mut foreign = own.clone();
    foreign.database_incarnation = "another-database".into();
    assert!(answered(&[foreign], SourceState::Collected).is_err());
    let mut other_row = rows(&[own]);
    other_row[0].0.manifest_sha256 = culprit_model::plan::digest(b"another answer").into();
    let read = receipts(HYPERSCALE_LOG_COMPONENTS_SOURCE, SourceState::Collected);
    assert!(LogRateAnswer::from_components(read, borrowed(&other_row)).is_err());
}

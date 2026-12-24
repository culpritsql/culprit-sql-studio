use super::*;

const SECOND: Duration = Duration::from_secs(1);

#[test]
fn a_refusal_rests_for_a_day_on_one_saved_connection() {
    let mut refusals = Refusals::default();
    refusals.remember("workers", "first login", SECOND);
    assert!(refusals.covers("workers", "first login"));
    assert!(!refusals.covers("workers", "second login"));
    assert!(!refusals.covers("blocking", "first login"));
    refusals.forget_old(REST);
    assert!(refusals.covers("workers", "first login"));
    refusals.forget_old(REST + SECOND);
    assert!(!refusals.covers("workers", "first login"));
}

#[test]
fn a_full_memory_forgets_its_oldest_refusal() {
    let mut refusals = Refusals::default();
    for number in 0..=MAX_FOCUSED_FAMILIES {
        refusals.remember(&number.to_string(), "login", SECOND * number as u32);
    }
    assert_eq!(refusals.0.len(), MAX_FOCUSED_FAMILIES);
    assert!(!refusals.covers("0", "login"));
    assert!(refusals.covers("1", "login"));
    assert!(refusals.covers(&MAX_FOCUSED_FAMILIES.to_string(), "login"));
}

use super::scripted::FakeRead;
use super::*;
use crate::rights;
use crate::row::Val;
use culprit_model::error::{ExpectedValue, FoundValue, RefusedAnswer};

#[tokio::test]
async fn a_single_row_read_and_the_coverage_of_a_source_say_which_answer_was_refused() {
    let row = NativeRow::of(&[("it", Val::Int(-1))]);
    let mut reader = FakeRead::new(vec![Ok(vec![row.clone()]), Ok(vec![]), Ok(vec![row.clone(), row.clone()])]);
    assert!(one(&mut reader, "SELECT 1").await.is_ok());
    for found in [0, 2] {
        let error = one(&mut reader, "SELECT 1").await.unwrap_err();
        assert_eq!(error.refused_answer(), Some(&RefusedAnswer::Rows { expected: 1, found }));
    }
    let coverage = source_failure("sample".into(), integer(&row, "it").unwrap_err(), rights::STATE.named).unwrap();
    let negative = RefusedAnswer::column("it", ExpectedValue::WholeNumber, FoundValue::OutOfRange);
    assert_eq!((coverage.stopped, coverage.refused), (Some(CollectionStop::InvalidPage), Some(negative)));
    // A changed source still ends everything that is read from it.
    assert!(source_failure("sample".into(), CollectionStop::SourceChanged.error(), rights::STATE.named).is_err());
}

/// A cut ends the whole read, and the server's own error costs one statement. So the server has to give up first.
#[test]
fn the_server_gives_up_on_a_lock_before_the_statement_is_cut_off() {
    for (limit, wait) in
        [(100, 50), (500, 250), (1_000, 750), (1_500, 1_250), (2_000, 1_750), (2_250, 2_000), (10_000, 2_000)]
    {
        assert_eq!(lock_wait_ms(limit), wait, "{limit}");
    }
    assert_eq!(lock_wait_ms(1_000), LOCK_WAIT_AFTER_A_GUARD_MS);
}

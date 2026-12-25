use super::scripted::FakeRead;
use super::*;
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
    let coverage = source_failure("sample".into(), integer(&row, "it").unwrap_err()).unwrap();
    let negative = RefusedAnswer::column("it", ExpectedValue::WholeNumber, FoundValue::OutOfRange);
    assert_eq!((coverage.stopped, coverage.refused), (Some(CollectionStop::InvalidPage), Some(negative)));
    // A changed source still ends everything that is read from it.
    assert!(source_failure("sample".into(), CollectionStop::SourceChanged.error()).is_err());
}

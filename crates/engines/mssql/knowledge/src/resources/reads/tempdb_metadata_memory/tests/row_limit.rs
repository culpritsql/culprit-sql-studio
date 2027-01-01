use super::*;

/// The read asks for one row past its limit, to tell a full list from one that was cut short.
#[tokio::test]
async fn a_source_that_returns_more_rows_than_it_was_asked_for_is_refused() {
    let native = owner(3, "16").await;
    let rows = |count| (0..count).map(|id| replace(&row(), &[("memory_consumer_id", Val::Int(id))])).collect();
    let limit = 2; // The feature point and one consumer.
    let mut io = FakeRead::new(vec![Ok(vec![layout_row()]), Ok(rows(2))]);
    let cut = read(&mut io, &native, limit).await.unwrap().unwrap();
    assert_eq!(cut.part, Some(SourcePart::FirstRows { of: None }));
    assert_eq!(io.calls[1].limit, 2);

    let mut io = FakeRead::new(vec![Ok(vec![layout_row()]), Ok(rows(3))]);
    let error = read(&mut io, &native, limit).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
}

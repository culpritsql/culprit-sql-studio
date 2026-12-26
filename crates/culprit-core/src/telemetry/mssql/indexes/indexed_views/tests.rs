use culprit_mssql::catalog::indexes::MssqlIndexedViewCatalog;
use culprit_mssql::test_support::indexed_views::view;

#[test]
fn saved_catalog_reason_preserves_original_bytes_until_explicit_reader_localization() {
    let message = culprit_model::message!("view.indexed_views.invalid");
    let original = culprit_model::i18n::scope("en", || MssqlIndexedViewCatalog {
        source: culprit_model::coverage::SourceOutcome {
            source: culprit_model::SourceId::parse(culprit_model::coverage::sources::INDEXES)
                .expect("a valid source identifier"),
            state: culprit_model::coverage::SourceState::Partial,
            reason: Some(message.clone().into()),
        },
        retained_index_rows: Some(1),
        parent_prefix_complete: false,
        indexes: vec![view()],
    });
    assert!(original.is_valid());
    let bytes = serde_json::to_vec(&original).unwrap();
    let digest_before = culprit_model::plan::digest(&bytes);
    let mut restored: MssqlIndexedViewCatalog =
        culprit_model::i18n::scope("fr", || serde_json::from_slice(&bytes).unwrap());
    assert_eq!(restored, original);
    assert_eq!(serde_json::to_vec(&restored).unwrap(), bytes);
    assert_eq!(culprit_model::plan::digest(&serde_json::to_vec(&restored).unwrap()), digest_before);
    culprit_model::i18n::scope("fr", || restored.source.refresh_language());
    assert_ne!(restored.source.reason_text(), original.source.reason_text());
    assert_eq!(restored.source.reason.as_ref().unwrap().source(), Some(&message));
    assert_eq!(restored.indexes, original.indexes);
    assert!(restored.is_valid());
    let mut snap: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../../fixtures/mssql-demo.json")).unwrap();
    culprit_mssql::facts::scan::set_indexed_views(&mut snap, Some(Box::new(original.clone()))).unwrap();
    snap.clear_observation_recorded_text();
    assert_eq!(culprit_mssql::facts::scan::indexed_views(&snap).unwrap().source.reason_text(), Some(""));
    let stored = serde_json::to_vec(&snap).unwrap();
    let mut loaded: crate::SnapshotDraft = serde_json::from_slice(&stored).unwrap();
    culprit_model::i18n::scope("fr", || loaded.render_recorded_messages());
    assert_eq!(culprit_mssql::facts::scan::indexed_views(&loaded).unwrap(), &restored);
}

//! Portable coverage and source-outcome tests moved from Core.

#[cfg(test)]
mod tests {
    use crate::error::{DatabaseCode, DatabaseFailure, local_operation_error_detail};
    use crate::{
        Bounded, Capability, Coverage, Error, ErrorCode, LocalizedText, MissingCapability, Source, SourceOutcome,
        SourceState,
    };

    const INDEXES: Source = Source {
        name: "indexes",
        reads: "index statistics",
        delivers: &[Capability::IndexUsage, Capability::TableStats],
        needs: &[],
    };

    #[test]
    fn database_detail_is_absent_from_shared_shapes_and_dropped_on_clone() {
        const MARKER: &str = "private-driver-canary";
        let error = Error::database(ErrorCode::QueryFailed, DatabaseFailure::Syntax, DatabaseCode::sql_state("42601"))
            .attach_native_detail(MARKER.into());
        assert!(local_operation_error_detail(&error).unwrap().contains(MARKER));
        assert!(local_operation_error_detail(&error.clone()).is_none());
        assert!(!format!("{error:?}").contains(MARKER));
        assert!(!serde_json::to_string(&error).unwrap().contains(MARKER));
        let mut coverage = Coverage::default();
        assert!(coverage.read::<()>(&Source::QUERY_LOG, Err(error)).is_none());
        let outcomes = coverage.outcomes();
        let (_, missing, notes) = coverage.finish();
        let saved = serde_json::to_string(&(outcomes, missing, notes)).unwrap();
        assert!(saved.contains("42601"));
        assert!(!saved.contains(MARKER));
    }

    #[test]
    fn merging_collection_parts_preserves_the_first_structured_repair() {
        crate::declare_advice_fragments! {
            const TEST_SQL: &[AdviceFragment] = {
                ENABLE_HISTORY => "ALTER DATABASE CURRENT SET QUERY_STORE = ON;",
            };
        }
        let mut first = Coverage::default();
        first.missing_capability(MissingCapability::sql(
            Capability::IntervalHistory,
            "Une explication.".into(),
            crate::AdviceSql::from_fragment(ENABLE_HISTORY),
        ));
        let mut later = Coverage::default();
        later.lacking(Capability::IntervalHistory, "Another diagnosis".into(), None);
        let mut combined = Coverage::default();
        combined.merge(first);
        combined.merge(later);
        let (_, missing, _) = combined.finish();
        assert_eq!(missing[0].reason.text(), "Une explication.");
        assert!(missing[0].fix.is_none());
        assert_eq!(missing[0].action.as_ref().unwrap().sql, crate::AdviceSql::from_fragment(TEST_SQL[0]));
    }

    #[test]
    fn partial_table_notes_and_merged_reasons_render_from_their_recorded_arguments() {
        use crate::i18n::scope;
        let first = crate::message!(
            "provider.sqlite.catalog.columns_unavailable",
            table = "docs",
            error = "no such module: fts9"
        );
        let second = crate::message!("provider.sqlite.settings.partial");
        let mut coverage = Coverage::default();
        scope("fr", || {
            coverage.partial_table(&INDEXES, "main.docs", first.clone());
            let mut later = Coverage::default();
            later.partial(&INDEXES, second.clone());
            coverage.merge(later);
            coverage.completed(&INDEXES, 5);
        });
        let outcomes = coverage.outcomes();
        let (_, _, notes) = coverage.finish();
        for language in ["en", "de", "fr", "es"] {
            scope(language, || {
                let mut outcome = outcomes[0].clone();
                outcome.refresh_language();
                assert_eq!(outcome.state, SourceState::Partial);
                assert_eq!(outcome.reason_text(), Some(format!("{} {}", first.render(), second.render()).as_str()));
                let mut note = notes[0].clone();
                note.refresh_language();
                assert_eq!(note.message.text(), first.render());
                assert_eq!(note.table.as_deref(), Some("main.docs"));
            });
        }
    }

    #[test]
    fn source_failures_keep_catalog_errors_and_hints_for_the_reader() {
        use crate::i18n::{MessageValue, scope};
        let message = crate::message!("provider.mysql.workload.digests_full", time = MessageValue::Duration(1500.0));
        let hint = crate::message!("provider.sqlite.error.interrupted.hint");
        let mut coverage = Coverage::with(vec![Capability::IndexUsage], vec![]);
        scope("fr", || {
            let error = Error::internal(message.clone()).with_hint(hint.clone());
            let json = serde_json::to_value(&error).unwrap();
            assert_eq!(json.as_object().unwrap().len(), 3, "catalog references stay out of the error wire format");
            coverage.source_failed(&INDEXES, &error);
        });
        let mut outcomes = coverage.outcomes();
        let (have, mut missing, mut notes) = coverage.finish();
        assert!(!have.contains(&Capability::IndexUsage));
        for language in ["en", "de", "fr", "es"] {
            scope(language, || {
                outcomes[0].refresh_language();
                notes[0].refresh_language();
                assert_eq!(outcomes[0].reason_text(), Some(message.render().as_str()));
                assert_eq!(notes[0].message.text(), message.render());
                for missing in &mut missing {
                    missing.render_messages();
                    assert_eq!(missing.fix.as_ref().map(LocalizedText::text), Some(hint.render().as_str()));
                    assert!(missing.reason.text().contains(&message.render()));
                }
            });
        }
    }

    #[test]
    fn empty_success_and_failure_have_different_outcomes() {
        let mut c = Coverage::default();
        assert_eq!(c.read_rows::<u8>(&INDEXES, Ok(vec![])), Some(vec![]));
        assert_eq!(c.outcomes()[0].state, SourceState::Empty);
        c.note(INDEXES.name, "This source has no visible rows.");
        assert_eq!(c.outcomes()[0].state, SourceState::Empty);
        c.source_failed(&INDEXES, &Error::internal("timeout"));
        assert_eq!(c.outcomes()[0].state, SourceState::Partial);
        c.completed(&INDEXES, 5);
        assert_eq!(c.outcomes()[0].state, SourceState::Partial, "a later successful part must not clear the failure");
    }

    #[test]
    fn parallel_source_parts_merge_conservatively_in_either_order() {
        for reverse in [false, true] {
            let mut a = Coverage::default();
            a.read_rows(&INDEXES, Ok(vec![1]));
            let mut b = Coverage::default();
            b.source_failed(&INDEXES, &Error::internal("timeout"));
            let combined = if reverse {
                b.merge(a);
                b
            } else {
                a.merge(b);
                a
            };
            assert_eq!(combined.outcomes().len(), 1);
            assert_eq!(combined.outcomes()[0].state, SourceState::Partial);
            assert_eq!(combined.outcomes()[0].reason_text(), Some("timeout"));
        }
    }

    #[test]
    fn configuration_can_establish_inapplicability_but_a_failure_cannot() {
        let mut c = Coverage::default();
        c.read(&INDEXES, Ok(false));
        c.not_applicable(&INDEXES, "Feature disabled");
        assert_eq!(c.outcomes()[0].state, SourceState::NotApplicable);
        let mut failed = Coverage::default();
        failed.source_failed(&INDEXES, &Error::internal("permission denied"));
        failed.not_applicable(&INDEXES, "Feature disabled");
        assert_eq!(failed.outcomes()[0].state, SourceState::Partial);
    }

    // One rule for every engine: a source that fails is a note and its capabilities locked with why, even ones the
    // probe expected, and the scan goes on.
    #[test]
    fn a_failed_source_is_a_note_and_its_capabilities_locked() {
        let mut c = Coverage::with(vec![Capability::IndexUsage], Vec::new());
        let read: Option<Vec<u8>> = c.read(&INDEXES, Err(Error::internal("statement timeout")));
        assert!(read.is_none());
        assert_eq!(c.read(&INDEXES, Ok(3)), Some(3));
        let (have, missing, notes) = c.finish();
        assert!(have.is_empty());
        assert_eq!(missing.len(), 2);
        assert_eq!(missing[0].reason.text(), "Reading index statistics failed: statement timeout");
        assert_eq!(notes.len(), 1);
        // Denied: the login lacks the permission, and the grant is the fix.
        let denied = Error::new(ErrorCode::PermissionDenied, "permission denied for pg_stat_user_indexes")
            .with_hint("GRANT pg_read_all_stats TO app;");
        let mut c = Coverage::default();
        c.source_failed(&INDEXES, &denied);
        let (_, missing, _) = c.finish();
        assert_eq!(missing[0].reason.text(), "This login lacks the permission to read index statistics.");
        assert_eq!(missing[0].fix.as_ref().map(LocalizedText::text), Some("GRANT pg_read_all_stats TO app;"));
    }

    #[test]
    fn a_capability_the_probe_expected_can_be_lost() {
        let mut c = Coverage::with(vec![Capability::TableStats, Capability::IndexUsage], Vec::new());
        c.lost_capability(MissingCapability::new(Capability::IndexUsage, "Reading it failed: timeout".into()));
        let (have, missing, _) = c.finish();
        assert_eq!(have, vec![Capability::TableStats]);
        assert_eq!(missing[0].capability, Capability::IndexUsage);
    }

    #[test]
    fn a_failed_source_locks_its_capability_unless_another_delivered_it() {
        let mut workload = Coverage::default();
        workload.delivered(Capability::IntervalHistory);
        let mut schema = Coverage::default();
        let denied = Error::new(ErrorCode::PermissionDenied, "VIEW DATABASE STATE permission denied");
        let indexes =
            Source { name: "index-usage", reads: "index usage", delivers: &[Capability::IndexUsage], needs: &[] };
        let history =
            Source { name: "query-store", reads: "query store", delivers: &[Capability::IntervalHistory], needs: &[] };
        schema.source_failed(&indexes, &denied.with_hint("GRANT VIEW DATABASE STATE TO app;"));
        schema.source_failed(&history, &Error::internal("timeout"));
        workload.merge(schema);
        let (have, missing, notes) = workload.finish();
        assert_eq!(have, vec![Capability::IntervalHistory]);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].capability, Capability::IndexUsage);
        assert_eq!(missing[0].reason.text(), "This login lacks the permission to read index usage.");
        assert_eq!(missing[0].fix.as_ref().map(LocalizedText::text), Some("GRANT VIEW DATABASE STATE TO app;"));
        assert_eq!(notes.len(), 1, "a refusal is said with its right");
    }

    /// A row that a full read doesn't have is gone. One that a cut read doesn't have may still be there.
    #[test]
    fn a_read_that_left_rows_out_is_partial_and_says_how_many_it_kept() {
        let read = |rows: Vec<u8>| {
            let mut coverage = Coverage::default();
            let (kept, more) = Bounded::of(rows.clone(), 2).into_parts();
            assert_eq!(coverage.read_bounded(&INDEXES, Ok(Bounded::of(rows, 2))), Some(kept.clone()));
            let outcome = coverage.outcomes().remove(0);
            (kept, more, outcome.state, outcome.reason_text().map(str::to_owned))
        };
        assert_eq!(read(vec![]), (vec![], false, SourceState::Empty, None));
        assert_eq!(read(vec![1, 2]), (vec![1, 2], false, SourceState::Collected, None));
        let said = "Only the first 2 rows of indexes were read. There are more.".to_owned();
        assert_eq!(read(vec![1, 2, 3]), (vec![1, 2], true, SourceState::Partial, Some(said)));

        let tables = |rows: &[(char, u8)]| {
            let whole = Bounded::of_groups(rows.to_vec(), 3, |a, b| a.0 == b.0);
            whole.read_as(|rows| Ok::<_, Error>(rows.into_iter().map(|row| row.1).collect::<Vec<_>>())).unwrap()
        };
        assert_eq!(tables(&[('a', 1), ('a', 2), ('b', 1)]).into_parts(), (vec![1, 2, 1], false));
        assert_eq!(tables(&[('a', 1), ('a', 2), ('b', 1), ('c', 1)]).into_parts(), (vec![1, 2, 1], true));
        assert_eq!(tables(&[('a', 1), ('b', 1), ('b', 2), ('b', 3), ('c', 1)]).into_parts(), (vec![1], true));

        let mut coverage = Coverage::default();
        let read = Bounded::of(vec![1, 2, 3], 2).read_as(|_| Ok::<_, Error>(vec!["the one issue"]));
        assert_eq!(coverage.read_bounded(&INDEXES, read).unwrap(), ["the one issue"]);
        let said = "Only the first 2 rows of indexes were read. There are more.";
        assert_eq!(coverage.outcomes()[0].reason_text(), Some(said), "it counts what was read");

        let mut coverage = Coverage::default();
        assert!(coverage.read_bounded::<u8>(&INDEXES, Err(Error::internal("refused"))).is_none());
        assert_eq!(coverage.outcomes()[0].state, SourceState::Unavailable);
    }

    #[test]
    fn mixed_native_and_catalog_reasons_merge_without_losing_authority_or_changing_state() {
        let source = Source { name: "mixed-test", reads: "test", delivers: &[], needs: &[] };
        let message = crate::message!("view.indexed_views.invalid");
        let mut coverage = Coverage::default();
        coverage.recorded(&source, SourceState::Collected, Some("native <raw> context".into()));
        coverage.recorded(&source, SourceState::Unavailable, message.clone());
        let original = coverage.outcomes().remove(0);
        assert_eq!(original.state, SourceState::Partial);
        let encoded = serde_json::to_vec(&original).unwrap();
        let mut restored: SourceOutcome = crate::i18n::scope("fr", || serde_json::from_slice(&encoded).unwrap());
        assert_eq!(serde_json::to_vec(&restored).unwrap(), encoded);
        crate::i18n::scope("fr", || restored.refresh_language());
        assert_eq!(restored.state, SourceState::Partial);
        assert_eq!(restored.source, original.source);
        assert_eq!(
            restored.reason_text(),
            Some(format!("native <raw> context {}", crate::i18n::scope("fr", || message.render())).as_str())
        );
        assert_ne!(restored.reason_text(), original.reason_text());
    }

    #[test]
    fn saved_reasons_reject_a_stale_independent_message_field_even_when_reason_is_null() {
        let raw = serde_json::json!({
            "source": "indexes", "state": "unavailable", "reason": null,
            "reason_message": { "kind": "catalog", "key": "view.indexed_views.invalid", "arguments": {} }
        });
        assert!(serde_json::from_value::<SourceOutcome>(raw).is_err());
    }
}

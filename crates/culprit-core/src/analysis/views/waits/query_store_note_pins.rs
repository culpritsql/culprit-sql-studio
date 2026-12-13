use super::snapshot_with;
use crate::{WaitStat, source_id};
use culprit_model::LocalizedText;
use culprit_model::coverage::{SourceOutcome, SourceState};

#[test]
fn query_store_notes_use_the_first_saved_source_refusal_before_version_or_settings() {
    culprit_model::i18n::scope("en", || {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        snapshot.server.version = "13.0.6300.2".into();
        snapshot.server.product = "SQL Server 2016".into();
        {
            let server = &mut snapshot.server;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
            let owner = roster.require(&server.engine).unwrap();
            server.set_platform_in(None, owner).unwrap()
        };
        snapshot.waits = vec![WaitStat {
            mechanism: None,
            category: "CPU".into(),
            wait_type: None,
            wait_ms: Some(10.0),
            tasks: None,
        }];
        snapshot.sources = [("Recorded refusal.", SourceState::Unavailable), ("Later evidence.", SourceState::Empty)]
            .into_iter()
            .map(|(reason, state)| SourceOutcome {
                source: culprit_model::SourceId::parse(&source_id::QUERY_STORE_SETTINGS.to_ascii_uppercase()).unwrap(),
                state,
                reason: Some(LocalizedText::raw(reason)),
            })
            .collect();

        let last_note = |snapshot: &_| {
            {
                let snapshot: &crate::SnapshotDraft = snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::views::waits::explain_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .unwrap()
            .notes
            .pop()
            .unwrap()
        };
        assert_eq!(
            last_note(&snapshot),
            "These are server totals since startup and can't be tied to queries. Recorded refusal."
        );
        snapshot.sources.remove(0);
        assert_eq!(
            last_note(&snapshot),
            "These are server totals since startup and can't be tied to queries. Query Store on SQL Server 2016 doesn't record waits per query; SQL Server 2017 and later do."
        );
    });
}

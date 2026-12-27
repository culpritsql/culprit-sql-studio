use super::{Machines, answers_of, asks_for_machines, nearest_to_machines, over_time};
use crate::{
    WindowRecordedCapture,
    facts::EngineFact,
    telemetry::{CollectionDescription, SnapshotDataset, SourceObservation},
};
use culprit_check_kit::own_machines::{HadLeft, OwnMachines};
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, EngineId, LocalizedText, OriginalDigest, Result, SourceContinuity,
    coverage::StateSourceCoverage, i18n::Message,
};
use culprit_portable_roster::engine_ids::{SQLITE, YUGABYTE};
use culprit_protocol::{
    DiagnosticCaptureRef, SourcePartition, StateSnapshotDescription,
    own_rows::{Lends, RowSource},
    saved_scan::{SavedCapture, SavedRow},
};
use culprit_yugabyte_knowledge::evidence::{YB_SERVERS_METRICS_SOURCE, YugabyteFact};
use culprit_yugabyte_portable::reports::NodeResources;

/// A made-up engine that counts its readings.
struct Shop;

impl Lends<Shop> for EngineFact {
    fn lend(&self) -> Option<&Shop> {
        Some(&Shop)
    }
}

impl OwnMachines for Shop {
    const SOURCE: &'static str = "shop_machines";

    fn over_time(facts: &[&Self]) -> Vec<Message> {
        if facts.is_empty() { Vec::new() } else { vec![format!("{} readings of the shop", facts.len()).into()] }
    }

    fn had_left<Source: RowSource<Row>, Row: SavedRow>(
        _: &SavedCapture<'_, Self, Source, Row>,
    ) -> Result<Option<HadLeft>> {
        Ok(None)
    }
}

fn recorded(engine: EngineId) -> WindowRecordedCapture {
    let resources = NodeResources {
        source: LocalizedText::default(),
        observed_from: String::new(),
        observed_until: String::new(),
        nodes_expected: None,
        partial: true,
        notes: Vec::new(),
        nodes: Vec::new(),
    };
    WindowRecordedCapture {
        engine,
        original: DiagnosticCaptureRef {
            capture: CaptureIdentity { observation_id: "reading".into(), revision: None },
            manifest_sha256: OriginalDigest::withheld(),
            source_scope_id: String::new(),
        },
        observed_from: String::new(),
        observed_until: String::new(),
        read_complete: true,
        sources: Vec::new(),
        facts: vec![EngineFact::Yugabyte(YugabyteFact::NodeResources(Box::new(resources)))],
    }
}

#[test]
fn each_engine_is_asked_about_its_own_captures_only() {
    let shop = answers_of::<Shop>(YUGABYTE, |_| unreachable!("it's only there for its type"));
    let captures = [recorded(YUGABYTE), recorded(SQLITE), recorded(YUGABYTE)];
    let said = |engine: Machines, captures: &[WindowRecordedCapture]| -> Vec<String> {
        super::said(&[engine], captures).iter().map(Message::render).collect()
    };
    assert_eq!(said(shop.clone(), &captures), ["2 readings of the shop"]);
    assert!(said(Machines { engine: SQLITE, ..shop }, &captures[..1]).is_empty(), "none of these captures is its own");
}

#[test]
fn an_engine_that_measures_its_machines_is_in_the_list() {
    let said = over_time(&[recorded(YUGABYTE)]);
    assert!(said[0].text().contains("read the nodes once"), "{said:?}");
    assert!(over_time(&[]).is_empty());
}

/// What a capture of the made-up shop recorded about itself.
fn capture(shop: &str, sources: &[&str], [from, until]: [&str; 2]) -> CollectionDescription {
    let coverage = |source: &&str| StateSourceCoverage::collected((*source).into(), 0);
    CollectionDescription {
        target: DatabaseIdentity::server(YUGABYTE, shop, "yb.example.test", 5433, None).into(),
        partition: SourcePartition::Target,
        source: "shop".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: from.into(),
            observed_until: until.into(),
            records: 0,
            sources: sources.iter().map(coverage).collect(),
        }),
    }
}

#[test]
fn only_a_read_of_the_same_database_that_asked_for_the_machines_belongs_to_an_incident() {
    let shop = answers_of::<Shop>(YUGABYTE, |_| unreachable!("it's only there for its type"));
    let (opened, near) = (["2026-03-04T10:00:00Z"; 2], ["2026-03-04T10:01:00Z"; 2]);
    let incident = capture("shop", &["polls"], opened);
    let other_database = capture("office", &["shop_machines"], near);
    let other_question = capture("shop", &["polls"], near);
    let machines = capture("shop", &["polls", "shop_machines"], near);
    let reads = [&other_database, &other_question, &machines];
    assert_eq!(shop.nearest(&incident, reads.into_iter().enumerate()), Some(2));
    assert_eq!(shop.nearest(&incident, reads[..2].iter().copied().enumerate()), None);
    assert_eq!(nearest_to_machines(&incident, [((), &machines)]), None, "YugabyteDB asks somebody else");
}

#[test]
fn a_capture_says_itself_whether_it_asked_for_the_machines() {
    let at = ["2026-03-04T10:00:00Z"; 2];
    assert!(asks_for_machines(&capture("shop", &[YB_SERVERS_METRICS_SOURCE], at)));
    assert!(!asks_for_machines(&capture("shop", &["pg_stat_activity"], at)));
}

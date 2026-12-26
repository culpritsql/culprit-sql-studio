use super::{Answers, answers_of, over_time};
use crate::{WindowRecordedCapture, facts::EngineFact};
use culprit_check_kit::own_machines::OwnMachines;
use culprit_model::{CaptureIdentity, EngineId, LocalizedText, OriginalDigest, i18n::Message};
use culprit_portable_roster::engine_ids::{SQLITE, YUGABYTE};
use culprit_protocol::{DiagnosticCaptureRef, own_rows::Lends};
use culprit_yugabyte_knowledge::evidence::YugabyteFact;
use culprit_yugabyte_portable::reports::NodeResources;

/// A made-up engine that counts its readings.
struct Shop;

impl Lends<Shop> for EngineFact {
    fn lend(&self) -> Option<&Shop> {
        Some(&Shop)
    }
}

impl OwnMachines for Shop {
    fn over_time(facts: &[&Self]) -> Vec<Message> {
        if facts.is_empty() { Vec::new() } else { vec![format!("{} readings of the shop", facts.len()).into()] }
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
    let said = |engine: Answers, captures: &[WindowRecordedCapture]| -> Vec<String> {
        super::said(&[engine], captures).iter().map(Message::render).collect()
    };
    assert_eq!(said(shop.clone(), &captures), ["2 readings of the shop"]);
    assert!(said((SQLITE, shop.1), &captures[..1]).is_empty(), "none of these captures is its own");
}

#[test]
fn an_engine_that_measures_its_machines_is_in_the_list() {
    let said = over_time(&[recorded(YUGABYTE)]);
    assert!(said[0].text().contains("read the nodes once"), "{said:?}");
    assert!(over_time(&[]).is_empty());
}

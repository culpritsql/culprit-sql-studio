//! A saved diagnosis is authenticated before a reader selects a language or disclosure level.
use super::{DerivedCaller, DerivedIncident, DerivedIncidentQuery, capture, incident};
use culprit_model::{
    i18n::{Message, MessageValue, scope},
    message,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages;
use culprit_protocol::reports::incident_history_report::IncidentHistoryEvidence;

fn recorded() -> DerivedIncident {
    let mut row = incident();
    row.entry.reasons.push(message!("view.incident_history.limit.predecessor").into());
    row.entry.evidence.push(IncidentHistoryEvidence {
        label: message!("view.incident_history.evidence.first").into(),
        availability: message!("view.incident_history.evidence.referenced").into(),
        capture: capture("original"),
        reference: None,
    });
    let mechanism = message!("view.cleanup.limit.point");
    row.mechanism = Some(mechanism.render());
    row.messages =
        DerivedIncidentMessages::for_entry(&row.entry, None, Some(mechanism), None, message!("view.synthesis.verify"));
    assert!(row.is_valid());
    row
}

#[test]
fn historical_references_must_match_their_link_even_when_the_payload_was_not_reopened() {
    let mut row = recorded();
    // A prior capture can be mentioned without being selected as a new analysis input.
    let link = &mut row.entry.evidence[0];
    link.capture = capture("historical");
    assert!(row.is_valid());
    row.entry.evidence[0].reference = Some(super::reference("historical"));
    assert!(row.is_valid());
    for stale in ["capture", "manifest", "scope", "row", "missing"] {
        let mut changed = row.clone();
        let link = &mut changed.entry.evidence[0];
        let other = capture("original");
        match stale {
            "capture" => link.capture.capture = other.capture,
            "manifest" => link.capture.manifest_sha256 = other.manifest_sha256,
            "scope" => link.capture.source_scope_id = other.manifest_sha256,
            "row" => link.reference.as_mut().unwrap().payload_sha256.clear(),
            "missing" => {
                link.reference = None;
                link.capture.manifest_sha256.clear();
            }
            _ => unreachable!(),
        }
        assert!(!changed.is_valid(), "{stale}");
        assert!(serde_json::from_value::<DerivedIncident>(serde_json::to_value(changed).unwrap()).is_err());
    }
}

#[test]
fn added_context_requires_selected_receipts_before_deduplication_and_preserves_history() {
    use crate::retained_synthesis::checks_synthesis::explanations::Explanation;
    let saved = recorded();
    let mut original = saved.entry;
    original.original = Some(saved.revision_reference.clone());
    let mut selected = original.evidence[0].clone();
    selected.reference = Some(super::reference("original"));
    let finish = |additional| {
        Explanation {
            context_evidence: vec![selected.clone(), additional],
            limitations: vec![original.reasons[0].message()],
            ..Default::default()
        }
        .finish(
            original.clone(),
            Vec::new(),
            &super::description(),
            saved.database.clone(),
            saved.original_interval.clone(),
        )
    };
    let completed = finish(selected.clone()).unwrap();
    assert_eq!(completed.revision_reference, saved.revision_reference);
    assert_eq!(completed.database, saved.database);
    assert_eq!(completed.original_interval, saved.original_interval);
    assert!(completed.is_valid());
    assert_eq!(completed.entry.evidence, [original.evidence[0].clone(), selected.clone()]);
    assert_eq!(completed.messages.evidence.len(), completed.entry.evidence.len());
    assert_eq!(completed.entry.reasons, original.reasons);

    assert!(finish(original.evidence[0].clone()).is_err(), "new context needs a concrete receipt");
    let mut foreign = selected.clone();
    foreign.capture = capture("earlier");
    assert!(finish(foreign.clone()).is_err(), "even a duplicate receipt must agree with its link");
    foreign.reference = Some(super::reference("earlier"));
    assert!(foreign.is_valid());
    assert!(finish(foreign).is_err(), "the earlier capture was not selected to add context");
}

#[test]
fn every_display_field_requires_its_own_recipe_on_read() {
    let row = recorded();
    let saved = serde_json::to_value(&row).unwrap();
    assert_eq!(serde_json::from_value::<DerivedIncident>(saved.clone()).unwrap(), row);
    for field in [
        "/victim_summary",
        "/mechanism",
        "/developer_action",
        "/verification",
        "/entry/title",
        "/entry/phase",
        "/entry/scope_label",
        "/entry/next_step",
        "/entry/reasons/0",
        "/entry/evidence/0/label",
        "/entry/evidence/0/availability",
    ] {
        let mut stale = saved.clone();
        *stale.pointer_mut(field).unwrap() = serde_json::json!("unbound prose");
        assert!(serde_json::from_value::<DerivedIncident>(stale).is_err(), "{field}");
    }
    for field in ["messages", "mechanism"] {
        let mut absent = saved.clone();
        absent.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<DerivedIncident>(absent).is_err(), "{field}");
    }
    for field in ["title", "mechanism", "verification", "reasons", "evidence"] {
        let mut absent = saved.clone();
        absent["messages"].as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<DerivedIncident>(absent).is_err(), "{field}");
    }
}

#[test]
fn language_refresh_never_shifts_original_evidence_or_reasons() {
    let row = recorded();
    for missing_link in [true, false] {
        let mut messages = row.messages.clone();
        let mut entry = row.entry.clone();
        messages.title = row.messages.verification.clone();
        if missing_link {
            messages.evidence.pop().unwrap();
        } else {
            messages.reasons.pop().unwrap();
        }
        assert!(messages.render_history(&mut entry).is_err());
        assert_eq!(entry, row.entry);
    }
}

#[test]
fn matching_display_text_cannot_authorize_untyped_or_hidden_arguments() {
    let mut row = recorded();
    // Saved bytes can hold an argument the product never writes.
    let saved = |mut message: serde_json::Value, name: &str, argument: serde_json::Value| -> Message {
        message["arguments"][name] = argument;
        serde_json::from_value(message).unwrap()
    };
    let condition = || serde_json::to_value(message!("view.incident_history.condition", kind = "blocked")).unwrap();
    let revision = || {
        serde_json::to_value(message!(
            "view.incident_history.revision",
            condition = "observation",
            revision = MessageValue::Digits("2".into())
        ))
        .unwrap()
    };
    let originals = [
        Message::from(row.victim_summary.clone()),
        saved(condition(), "kind", serde_json::json!({"kind": "text", "value": "blocked"})),
        saved(condition(), "kind", serde_json::json!({"kind": "keyword", "value": "not-a-condition"})),
        message!(
            "view.incident_history.revision",
            condition = "observation",
            revision = MessageValue::Digits("not-a-number".into())
        ),
        saved(
            revision(),
            "condition",
            serde_json::json!({"kind": "message", "value": {"kind": "text", "text": "raw nested text"}}),
        ),
    ];
    for original in originals {
        row.victim_summary = original.render();
        row.messages.victim_summary = original;
        assert!(!row.is_valid());
        assert!(serde_json::from_value::<DerivedIncident>(serde_json::to_value(&row).unwrap()).is_err());
    }
    let mut wire = serde_json::to_value(recorded()).unwrap();
    wire["messages"]["verification"]["arguments"]["unused"] = serde_json::json!({"kind":"text","value":"hidden"});
    assert!(serde_json::from_value::<DerivedIncident>(wire).is_err());
}

#[test]
fn a_reader_can_choose_a_language_without_rewriting_archived_evidence() {
    let original = scope("en", recorded);
    let bytes = serde_json::to_vec(&original).unwrap();
    scope("fr", || {
        let mut read: DerivedIncident = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(bytes, serde_json::to_vec(&read).unwrap());
        read.refresh_for_reader().unwrap();
        assert_eq!(read.messages, original.messages);
        assert_eq!(read.revision_reference, original.revision_reference);
        assert_eq!(read.entry.title.as_str(), original.messages.title.render());
        assert_eq!(read.verification, original.messages.verification.render());
        assert_eq!(read.entry.evidence[0].label.as_str(), original.messages.evidence[0].label.render());
        assert!(read.is_valid());
        if culprit_model::i18n::languages().iter().any(|language| language.code == "fr") {
            assert_ne!(read.entry.title, original.entry.title);
        }
    });
}

#[test]
fn nobody_reads_the_password_in_the_name_of_a_caller() {
    let client = || ActivityClient {
        application: serde_json::from_value("App=orders;Pwd=pa55".into()).unwrap(),
        user: Some("reader".into()),
        host: None,
    };
    let evidence = super::reference("original");
    let query = DerivedIncidentQuery::from_event(
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        Some(client()),
        evidence.clone(),
    );
    let mut row = recorded();
    row.caller = Some(DerivedCaller { client: Some(client()), session_context: None, evidence });
    row.candidate_queries = vec![query.clone()];
    row.candidate_queries[0].caller = row.caller.clone();
    let mut read = row.clone();
    read.refresh_for_reader().unwrap();
    for caller in [query.caller, read.caller, read.candidate_queries.remove(0).caller] {
        let client = caller.unwrap().client.unwrap();
        assert_eq!(client.application.as_deref(), Some("App=orders;Pwd=…"));
        assert_eq!(client.user.as_deref(), Some("reader"));
    }
}

#[test]
fn disclosure_masks_nested_arguments_once_and_rebuilds_every_cached_sentence() {
    const CANARY: &str = "private-incident-canary-23";
    let mut row = recorded();
    let private = message!(
        "view.incident_history.revision",
        condition = MessageValue::private_engine_text(CANARY),
        revision = MessageValue::Digits("9007199254740993".into())
    );
    row.entry.title = private.clone().into();
    row.entry.next_step = private.clone().into();
    row.entry.reasons[0] = private.clone().into();
    row.entry.evidence[0].label = private.clone().into();
    row.entry.evidence[0].availability = private.clone().into();
    let observed_at = "2026-10-28T11:23:15.001234567Z";
    let timing = message!("incident.native.checksum", at = MessageValue::Timestamp(observed_at.into()));
    let mechanism = Message::sequence(vec![private.clone(), timing, message!("view.cleanup.limit.point")], "\n\n");
    row.victim_summary = private.render();
    row.mechanism = Some(mechanism.render());
    row.developer_action = private.render();
    row.verification = private.render();
    row.messages = DerivedIncidentMessages::for_entry(&row.entry, None, Some(mechanism), None, private);
    assert!(row.is_valid());
    let saved = serde_json::to_string(&row).unwrap();
    assert!(saved.contains(CANARY));
    let mut projected: DerivedIncident = serde_json::from_str(&saved).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    projected.redact_for_grammar(owner.grammar()).unwrap();
    let output = serde_json::to_string(&projected).unwrap();
    assert!(!output.contains(CANARY));
    assert!(output.contains("9007199254740993"));
    assert!(projected.mechanism.as_deref().unwrap().contains(observed_at));
    assert!(projected.is_valid());
    assert_eq!(projected.entry.title.as_str(), projected.messages.title.render());
    assert_eq!(projected.entry.reasons[0].as_str(), projected.messages.reasons[0].render());
    assert_eq!(projected.entry.evidence[0].label.as_str(), projected.messages.evidence[0].label.render());
    projected.redact_for_grammar(owner.grammar()).unwrap();
    assert_eq!(serde_json::to_string(&projected).unwrap(), output);

    row.victim_summary.push_str("stale");
    let before = row.clone();
    assert!(row.redact_for_grammar(owner.grammar()).is_err());
    assert!(row.refresh_for_reader().is_err());
    assert_eq!(row, before);
}

#[test]
fn a_stored_incident_keeps_its_session_and_slot_and_hides_the_value_the_engine_quoted() {
    let mut row = recorded();
    let victim = message!("view.metadata_queue.candidate.victim", session = "61");
    let slot = message!("incident.native.slot.reason", slot = "slot_2", reason = "row 'customer-804512' was removed");
    row.entry.title = victim.clone().into();
    row.victim_summary = victim.render();
    row.mechanism = Some(slot.render());
    row.messages = DerivedIncidentMessages {
        title: victim.clone(),
        victim_summary: victim.clone(),
        mechanism: Some(slot),
        ..row.messages
    };
    assert!(row.is_valid());
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    row.redact_for_grammar(roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap().grammar()).unwrap();
    assert_eq!(row.entry.title.as_str(), victim.render());
    assert_eq!(row.victim_summary, victim.render());
    let mechanism = row.mechanism.unwrap();
    assert!(mechanism.contains("slot_2") && !mechanism.contains("804512"), "{mechanism}");
}

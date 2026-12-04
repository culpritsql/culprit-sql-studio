use culprit_model::{
    PlanPolicy, Result,
    deadlock::Deadlock,
    plan::{ClockWitness, DeadlockCodec, EventCodec, NativeLogLimits, ParsedPlan, PlanCodec, Probe},
};

use super::{ExtendedEventsBatch, OwnerFacts, deadlocks, events, parser, showplan, xml};

pub(super) struct Showplan;

impl PlanCodec for Showplan {
    type Facts = OwnerFacts;

    fn parse(&self, probe: &Probe<'_>, _: &'static PlanPolicy) -> Result<ParsedPlan<Self::Facts>> {
        let (document, original) = xml::document_text(probe.document);
        let rewritten = xml::ENCODINGS.iter().any(|&(old, new)| document.contains(old) || document.contains(new));
        parser::parse_statement_at(document, None, probe.positioned && original && !rewritten)
    }

    fn redact_raw(&self, text: &str, policy: &'static PlanPolicy) -> Result<Option<String>> {
        Ok(Some(showplan::redact_showplan(text, policy.grammar())))
    }
}

pub(super) struct DeadlockXml;

impl DeadlockCodec for DeadlockXml {
    fn parse(&self, text: &str, clock: Option<ClockWitness>) -> Result<Vec<Deadlock>> {
        deadlocks::parse_pasted(text, clock)
    }
}

pub(super) struct EventsXel;

impl EventCodec for EventsXel {
    type Batch = ExtendedEventsBatch;

    fn parse(&self, bytes: &[u8], limits: &NativeLogLimits) -> Result<Self::Batch> {
        events::parse_xel_batch(bytes, *limits)
    }
}

pub(super) struct EventsXml;

impl EventCodec for EventsXml {
    type Batch = ExtendedEventsBatch;

    fn parse(&self, bytes: &[u8], limits: &NativeLogLimits) -> Result<Self::Batch> {
        events::parse_xml_batch(bytes, *limits)
    }
}

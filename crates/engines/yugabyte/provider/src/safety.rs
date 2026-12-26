//! Attach the resolved wire driver and actual telemetry session setup to a declared read.
use culprit_model::Result;
use culprit_yugabyte_knowledge::reads::recipes::Registration;

pub fn fingerprint(read: &Registration) -> Result<String> {
    Ok(culprit_pgwire_host::safety::fingerprint(&crate::wire::POLICY, &read.limit, &read.guarded_templates()?))
}

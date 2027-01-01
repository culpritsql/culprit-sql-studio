//! Attach the resolved wire driver and actual telemetry session setup to a declared read.
use culprit_model::Result;
use culprit_yugabyte_knowledge::{family::declared::Declared, probe::Probe, reads::PRODUCT};

pub fn fingerprint(read: &Declared<Probe>) -> Result<String> {
    let templates = PRODUCT.guarded_templates(read)?;
    Ok(culprit_pgwire_host::safety::fingerprint(&crate::wire::POLICY, &read.limit, &templates))
}

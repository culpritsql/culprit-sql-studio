//! A made-up server that counts statements.
use super::*;
use crate::statement_changes::{CountedStatements, ListLimits};
use culprit_model::NativeQueryIdentity;
use culprit_protocol::CollectionStop;
use std::{convert::Infallible, time::Duration};

#[derive(Clone, Copy)]
pub(super) struct Tally;

impl CountedStatements for Tally {
    type Entry = u32;
    type Statement = u32;

    fn entry(identity: &NativeQueryIdentity) -> Result<u32> {
        identity.query_id.parse().map_err(|_| CollectionStop::InvalidPage.error())
    }

    fn statement(entry: u32) -> u32 {
        entry
    }

    fn is_nested(_: &NativeQueryIdentity) -> bool {
        false
    }

    fn work(&self, _: &[StatementCounter]) -> Vec<f64> {
        vec![]
    }

    fn limits(&self) -> ListLimits {
        ListLimits { places: &[], every_statement_after: Duration::ZERO, remembered_bytes: 0 }
    }
}

impl CountedServer for Tally {
    const ENGINE: EngineId = EngineId::from_static("test-owner");
    const SOURCE: &'static str = "tally_view";
    const SCOPE: MeasurementScope = MeasurementScope::Database;
    const HAS_ROLE: bool = false;
    type Statements = Self;
    type Owner<'a> = ();
    type Costs = Infallible;

    fn owner(_: &StatementCounterSample) -> Result<()> {
        Ok(())
    }

    fn is_text_of_another_user(context: &BTreeMap<String, String>) -> bool {
        context.contains_key("text-of")
    }
}

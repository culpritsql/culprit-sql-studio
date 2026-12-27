//! Bind a statement-only capture to the exact wait and participants selected from its poll.
use super::{MssqlFact, capture_binding::CaptureBinding, operational::scoped_snapshot};
use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::Result;
use culprit_mssql::{
    activity::{
        blocking::{BlockingLookup, statements::BlockingStatements},
        reads::held::telemetry::blocking_statements::{StatementRead, StatementRequest},
    },
    dataset::MssqlDataset,
};
use culprit_protocol::{
    CollectionStop,
    activity::{AskedChain, SnapshotSelectionFocus},
};

fn participants(request: &CollectionRequest) -> Result<(&ActivityRequestFocus, &AskedChain)> {
    request.subject.require_database()?;
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::BlockingStatements)),
        input:
            Some(SnapshotInput::Focused {
                focus: SnapshotSelectionFocus::RequestAmongOthers { focus, others },
                partition: None,
            }),
    } = &request.selection
    else {
        return Err(CollectionStop::InvalidPage.error());
    };
    if !focus.is_blocking_focus() {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok((focus, others))
}

impl CaptureBinding for StatementRequest {
    type Frame = StatementRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        let (focus, chain) = participants(request)?;
        Ok(Self(BlockingLookup::from_focus(focus, chain)?))
    }

    fn bind(read: StatementRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        let (focus, chain) = participants(request)?;
        let result = BlockingStatements::bind(focus.clone(), chain, &read.context, read.texts)?;
        let description = scoped_snapshot(
            read.context,
            result.coverage(),
            MssqlFact::BlockingStatementsScope { result: Box::new(result) },
        )?;
        Ok(FrozenObservation { description, records: Vec::new() })
    }
}

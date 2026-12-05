//! Adapter from native deployment evidence to Core’s report accounting unit.
use crate::value::Rec;
use culprit_core::{Result, telemetry::DataIoAccounting};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeDeployment(culprit_mssql_knowledge::platform::NativeDeployment);

impl NativeDeployment {
    pub(crate) fn decode(row: &Rec) -> Result<Self> {
        culprit_mssql_knowledge::platform::NativeDeployment::decode(row).map(Self)
    }

    pub(crate) fn hyperscale(&self) -> bool {
        self.0.hyperscale()
    }

    pub(crate) fn conventional(&self) -> bool {
        self.0.conventional()
    }

    pub(crate) fn data_io_accounting(&self) -> DataIoAccounting {
        if self.hyperscale() {
            DataIoAccounting::ComputeLocalSsd
        } else if self.conventional() {
            DataIoAccounting::DataFiles
        } else {
            DataIoAccounting::Unknown
        }
    }

    pub(crate) fn replica_id(&self) -> Option<&str> {
        self.0.replica_id()
    }
}

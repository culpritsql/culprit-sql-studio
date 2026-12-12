//! Explicit companion selections share one action budget; their native and archive scopes stay independent.
use super::{CommonArgs, EvidenceCommand, ReadPlan, Result};
use culprit_warehouse::evidence::CompanionReadPlan;

pub(super) struct EvidenceSelection {
    pub common: CommonArgs,
    pub plan: ReadPlan,
}

impl EvidenceSelection {
    pub fn from_command(command: EvidenceCommand) -> Result<Self> {
        Ok(match command {
            EvidenceCommand::Read(args) => Self {
                common: args.common,
                plan: ReadPlan {
                    families: args.families.into_iter().map(Into::into).collect(),
                    analysis: None,
                    population: None,
                    companions: CompanionReadPlan::default(),
                },
            },
            EvidenceCommand::Analyze(args) => Self { plan: args.validate_selection()?, common: args.common },
        })
    }
}

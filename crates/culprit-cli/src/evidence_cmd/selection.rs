//! Explicit companion selections share one action budget; their native and archive scopes stay independent.
use super::*;
use culprit_workspace::evidence::{
    RetainedDefinition,
    capture::{CompanionReadPlan, DefinitionRead, ReadPlan},
};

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
            EvidenceCommand::Analyze(args) => {
                args.validate_selection()?;
                let definitions = match args.definitions_range {
                    Some(range) => Some(DefinitionRead {
                        range,
                        kind: RetainedDefinition::for_analysis(args.analysis)
                            .ok_or_else(|| DeliveryProblem::InvalidContract.error())?,
                    }),
                    None => None,
                };
                Self {
                    common: args.common,
                    plan: ReadPlan {
                        families: args.analysis.families(),
                        analysis: Some(args.analysis),
                        population: args.workload_population,
                        companions: CompanionReadPlan {
                            activity: args.activity_range,
                            compilation_baseline: args.compilation_baseline,
                            cache_baseline: args.cache_baseline,
                            blocking: args.blocking_range,
                            definitions,
                        },
                    },
                }
            }
        })
    }
}

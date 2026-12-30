//! Native discovery, observed population membership and final evidence carry different authority.
use super::{NativeIdentity, NativeLayout, NativeRow, Result, RuntimePopulationCatalog, integer, invalid_data};
use crate::{
    database_identity::GovernanceProjection,
    query_store::{
        population::Population,
        replicas::{Catalog, observed_catalog},
        window::FrozenWindow,
    },
};

pub(super) enum Profile {
    Requested(GovernanceProjection),
    Read { layout: NativeLayout, no_secondary: bool, projection: Result<GovernanceProjection> },
}

impl Profile {
    pub(super) fn observe(&mut self, row: &NativeRow) -> Result<NativeLayout> {
        let Self::Requested(request) = *self else { return Err(invalid_data()) };
        let layout = NativeLayout::decode(row)?;
        let no_secondary = integer(row, "no_secondary")? == 1;
        let projection = match request {
            GovernanceProjection::Identity => Ok(GovernanceProjection::Identity),
            GovernanceProjection::ConfiguredLogRates => crate::resources::log_rates::capability(row)
                .map(|available| if available { request } else { GovernanceProjection::Identity }),
        };
        *self = Self::Read { layout, no_secondary, projection };
        Ok(layout)
    }

    pub(super) fn observed(&self) -> Option<NativeLayout> {
        match self {
            Self::Requested(_) => None,
            Self::Read { layout, .. } => Some(*layout),
        }
    }

    pub(super) fn has_no_secondary(&self) -> bool {
        matches!(self, Self::Read { no_secondary: true, .. })
    }

    /// Failure of an optional projection must not discard an otherwise usable identity.
    pub(super) fn projection(&self) -> GovernanceProjection {
        match self {
            Self::Requested(request) => *request,
            Self::Read { projection, .. } => projection.as_ref().copied().unwrap_or(GovernanceProjection::Identity),
        }
    }

    pub(super) fn admits_log_rates(&self) -> Result<bool> {
        match self {
            Self::Requested(_) => Ok(false),
            Self::Read { projection, .. } => projection
                .as_ref()
                .map(|detail| *detail == GovernanceProjection::ConfiguredLogRates)
                .map_err(Clone::clone),
        }
    }
}

#[derive(Default)]
pub(super) enum Membership {
    #[default]
    Undiscovered,
    Unpartitioned(RuntimePopulationCatalog),
    Declared {
        original: Catalog,
        catalog: RuntimePopulationCatalog,
    },
    AwaitingSummaries,
    Observed(RuntimePopulationCatalog),
}

impl Membership {
    pub(super) fn from_replicas(original: Catalog) -> Result<Self> {
        let catalog = original.population_catalog()?;
        Ok(Self::Declared { original, catalog })
    }

    pub(super) fn catalog(&self) -> Option<&RuntimePopulationCatalog> {
        match self {
            Self::Undiscovered | Self::AwaitingSummaries => None,
            Self::Unpartitioned(catalog) | Self::Observed(catalog) | Self::Declared { catalog, .. } => Some(catalog),
        }
    }

    pub(super) fn original(&self) -> Option<&Catalog> {
        match self {
            Self::Declared { original, .. } => Some(original),
            _ => None,
        }
    }

    /// SQL Server 2025 lists a group for every role, also without a replica in it. So the list alone can't say that a user
    /// has to choose: that takes the rows of the window.
    pub(super) fn needs_rows_to_choose(&self) -> bool {
        matches!(self, Self::Declared { catalog, .. } if catalog.requires_selection)
    }

    /// The groups that wrote between these two times say whose rows a question means.
    pub(super) fn choose_by(
        &mut self,
        wrote: impl Iterator<Item = Population>,
        between: Option<(&str, &str)>,
    ) -> Result<()> {
        match self {
            Self::AwaitingSummaries | Self::Observed(_) => {
                let (from, until) = between.ok_or_else(super::summaries::unobserved)?;
                *self = Self::Observed(observed_catalog(wrote, from, until)?);
            }
            Self::Declared { original, catalog } => {
                let group = |population| match population {
                    Population::ReplicaGroup(id) => Some(id),
                    Population::Unpartitioned | Population::AllGroups => None,
                };
                *catalog = original.catalog_of_writers(&wrote.filter_map(group).collect())?;
            }
            Self::Undiscovered | Self::Unpartitioned(_) => {}
        }
        Ok(())
    }

    /// The group that a question without a group means.
    pub(super) fn only_group(&self) -> Option<&NativeIdentity> {
        let [only] = self.catalog()?.populations.as_slice() else { return None };
        Some(&only.identity)
    }

    /// A genuinely empty replica catalog requires a complete runtime summary.
    pub(super) fn relies_on_summaries(&self) -> bool {
        matches!(self, Self::AwaitingSummaries | Self::Observed(_))
    }
}

/// A verified window alone may supply optional governance evidence. Rechecking it
/// withdraws that authority before the first await, including on cancellation.
#[derive(Default)]
pub(super) enum Window {
    #[default]
    Unread,
    Provisional(FrozenWindow),
    Verified(FrozenWindow),
}

impl Window {
    pub(super) fn current(&self) -> Option<&FrozenWindow> {
        match self {
            Self::Unread => None,
            Self::Provisional(window) | Self::Verified(window) => Some(window),
        }
    }

    pub(super) fn verified(&self) -> Option<&FrozenWindow> {
        if let Self::Verified(window) = self { Some(window) } else { None }
    }

    pub(super) fn withdraw(&mut self) -> Option<&mut FrozenWindow> {
        if let Self::Verified(window) = self {
            *self = Self::Provisional(window.clone());
        }
        match self {
            Self::Provisional(window) => Some(window),
            _ => None,
        }
    }

    pub(super) fn invalidate(&mut self) {
        if let Some(window) = self.withdraw() {
            window.invalidate_endpoint();
        }
    }
}

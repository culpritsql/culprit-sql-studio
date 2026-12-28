//! A scan of one database with only its saved SQL Server reads.
use super::{Fact, Source};
use crate::{
    catalog::projection::{MssqlIndexExt, MssqlTableExt},
    snapshot_facts::MssqlSnapshotFacts,
};
use culprit_model::{
    MeasurementScope, Result,
    catalog::{IndexStat, TableStat},
    error_detail::DeliveryProblem,
    native_counters::NativeCounterSet,
    resources::SpaceUsage,
};
use culprit_mssql_portable::reports::page_reads::PageServerReadSummary;
use culprit_protocol::{
    CollectionTarget,
    own_rows::Lends,
    own_scan::{HostScan, LendsCatalog, LendsPlans, LentPlan, Place, ScanFacts, ScanMeasures, ScanSubject},
};

pub struct Scan {
    target: CollectionTarget,
    facts: Vec<Fact>,
    pub statements_from: Option<&'static str>,
    pub plan: Option<PageServerReadSummary>,
}

impl Scan {
    pub fn new(target: &CollectionTarget) -> Self {
        Self { target: target.clone(), facts: Vec::new(), statements_from: None, plan: None }
    }

    fn position(&self, place: Place<'_, Fact>) -> Result<Option<usize>> {
        let mut positions = self.facts.iter().enumerate().filter_map(|(index, fact)| {
            let belongs = match place {
                Place::Own(matches) => matches(fact),
                Place::Jobs => matches!(fact, Fact::AgentJobs { .. }),
                Place::Failures => matches!(fact, Fact::MemoryFailures(_)),
            };
            belongs.then_some(index)
        });
        let first = positions.next();
        if positions.next().is_some() {
            return Err(DeliveryProblem::Conflict.error());
        }
        Ok(first)
    }
}

impl HostScan for Scan {
    type Source = Source;
}

impl ScanSubject for Scan {
    fn is_about(&self, target: &CollectionTarget) -> bool {
        self.target == *target
    }
}

impl ScanFacts<Fact> for Scan {
    fn facts<'a>(&'a self) -> impl Iterator<Item = &'a Fact>
    where
        Fact: 'a,
    {
        self.facts.iter()
    }
    fn place(&self, place: Place<'_, Fact>) -> Result<Option<&Fact>> {
        Ok(self.position(place)?.map(|index| &self.facts[index]))
    }
    fn place_mut(&mut self, place: Place<'_, Fact>) -> Result<Option<&mut Fact>> {
        Ok(self.position(place)?.map(|index| &mut self.facts[index]))
    }
    fn fill(&mut self, place: Place<'_, Fact>, fact: Option<Fact>) -> Result<()> {
        if let Some(index) = self.position(place)? {
            self.facts.remove(index);
        }
        self.facts.extend(fact);
        Ok(())
    }
    fn add(&mut self, _: &str, _: MeasurementScope, fact: Fact) {
        self.facts.push(fact);
    }
    fn remove(&mut self, unwanted: &dyn Fn(&Fact) -> bool) {
        self.facts.retain(|fact| !unwanted(fact));
    }
}

impl ScanMeasures for Scan {
    fn counters(&self) -> &[NativeCounterSet] {
        &[]
    }
    fn spaces(&self) -> impl Iterator<Item = &SpaceUsage> {
        std::iter::empty()
    }
}

impl Lends<MssqlSnapshotFacts> for Scan {
    fn lend(&self) -> Option<&MssqlSnapshotFacts> {
        None
    }
}

impl LendsCatalog<MssqlTableExt, MssqlIndexExt> for Scan {
    fn tables<'a>(&'a self) -> impl Iterator<Item = (&'a TableStat, &'a MssqlTableExt)>
    where
        MssqlTableExt: 'a,
    {
        std::iter::empty()
    }
    fn indexes<'a>(&'a self) -> impl Iterator<Item = (&'a IndexStat, &'a MssqlIndexExt)>
    where
        MssqlIndexExt: 'a,
    {
        std::iter::empty()
    }
}

impl LendsPlans<PageServerReadSummary> for Scan {
    fn statements_from(&self) -> Option<&str> {
        self.statements_from
    }
    fn plans<'a>(&'a self) -> impl Iterator<Item = LentPlan<'a, PageServerReadSummary>>
    where
        PageServerReadSummary: 'a,
    {
        self.plan.iter().map(|own| LentPlan {
            query_id: "7",
            plan_id: "11",
            query_identity: None,
            plan_identity: None,
            own,
        })
    }
}

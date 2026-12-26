/// The role of a bounded read in a retained page investigation.
#[derive(Clone, Copy)]
pub enum PageInvestigation {
    Wait,
    Tasks,
    Writers,
    Holders,
}

//! Borrowed inputs the host asks the original-capture reader to authenticate.

pub enum PagePrerequisite<'a, Activity, Context, Request, Writers, Holders> {
    Tasks { activity: &'a Activity, context: &'a Context, requests: &'a [Request] },
    Writers(&'a Writers),
    Holders(&'a Holders),
}

/// The role of a bounded read in a retained page investigation.
#[derive(Clone, Copy)]
pub enum PageInvestigation {
    Wait,
    Tasks,
    Writers,
    Holders,
}

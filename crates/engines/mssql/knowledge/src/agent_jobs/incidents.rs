use culprit_model::plan::digest;

pub struct FailedAgentRun<'a> {
    pub job: &'a str,
    pub run: &'a str,
}

/// A checked row must be the failed job-summary record itself. Failed steps do not establish failed runs.
pub fn failed_summary<'a>(
    key: &str,
    job: &'a str,
    instance: &'a str,
    step: &str,
    status: i32,
) -> Option<FailedAgentRun<'a>> {
    (step == "0" && status == 0 && key == digest(instance.as_bytes())).then_some(FailedAgentRun { job, run: instance })
}

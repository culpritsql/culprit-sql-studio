use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlPageWritePlanProof {
    pub target_key: String,
    pub native_plan_sha256: OriginalDigest,
    pub native_statement_sha256: OriginalDigest,
    pub input_sha256: OriginalDigest,
    pub accesses: Vec<MssqlPageWriteAccess>,
}

impl MssqlPageWritePlanProof {
    pub fn new<Request: RequestObservation>(
        target: &MappedPageTarget,
        candidate: &PageWaitWriterCandidate<Request>,
        native_plan_sha256: impl Into<OriginalDigest>,
        native_statement_sha256: impl Into<OriginalDigest>,
        mut accesses: Vec<MssqlPageWriteAccess>,
    ) -> Result<Self> {
        let (native_plan_sha256, native_statement_sha256) = (native_plan_sha256.into(), native_statement_sha256.into());
        accesses.sort_by_key(|access| access.node_id);
        let target_key = target.writer_target_key()?;
        let input_sha256 =
            input(&target_key, &native_plan_sha256, &native_statement_sha256, candidate, &accesses)?.into();
        let value = Self { target_key, native_plan_sha256, native_statement_sha256, input_sha256, accesses };
        if !value.matches(target, candidate) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(value)
    }

    pub fn is_valid(&self) -> bool {
        valid_digest(&self.target_key)
            && [&self.native_plan_sha256, &self.native_statement_sha256, &self.input_sha256]
                .into_iter()
                .all(OriginalDigest::is_valid)
            && (1..=MAX_PAGE_WAIT_WRITE_ACCESSES).contains(&self.accesses.len())
            && self.accesses.windows(2).all(|pair| pair[0].node_id < pair[1].node_id)
    }

    pub fn matches<Request: RequestObservation>(
        &self,
        target: &MappedPageTarget,
        candidate: &PageWaitWriterCandidate<Request>,
    ) -> bool {
        self.is_valid()
            && target.writer_target_key().is_ok_and(|key| key == self.target_key)
            && candidate.request_state == PageWaitRequestState::SameStatement
            && candidate.plan_identity.as_ref().is_some_and(NativeIdentity::is_valid)
            && candidate.request.as_ref().is_some_and(|request| {
                request.is_valid() && request.has_statement() && request.statement_identity().is_some()
            })
            && candidate.plan.is_available()
            && self.input(candidate).is_ok_and(|input| input == self.input_sha256)
    }

    fn input<Request: RequestObservation>(&self, candidate: &PageWaitWriterCandidate<Request>) -> Result<String> {
        input(&self.target_key, &self.native_plan_sha256, &self.native_statement_sha256, candidate, &self.accesses)
    }
}

fn input<Request: RequestObservation>(
    target: &str,
    plan: &str,
    statement: &str,
    candidate: &PageWaitWriterCandidate<Request>,
    accesses: &[MssqlPageWriteAccess],
) -> Result<String> {
    let request = candidate.request.as_ref().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    hash(&(
        "mssql-page-write-plan-v1",
        target,
        plan,
        statement,
        &candidate.parent,
        request.key(),
        request.statement_identity(),
        request.statement(),
        &candidate.plan_identity,
        &candidate.plan,
        accesses,
    ))
}

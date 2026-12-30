#[cfg(test)]
mod tests {
    #[test]
    fn native_output_meaning_is_explicit_per_engine_and_never_a_generic_elapsed_or_client_read_inference() {
        use culprit_portable_roster::engine_ids::{POSTGRES, YUGABYTE};
        let roster = culprit_portable_roster::builtin_roster();
        assert_eq!(
            crate::own_policies(&culprit_portable_roster::engine_ids::MSSQL).wait_rules.mechanism("ASYNC_NETWORK_IO"),
            Some(culprit_model::waits::WaitMechanism::ClientResultOutput)
        );
        for engine in roster.engines().map(|owner| owner.id()) {
            // YSQL has PostgreSQL's processes and their waits.
            let expected = [POSTGRES, YUGABYTE]
                .contains(&engine)
                .then_some(culprit_model::waits::WaitMechanism::ClientResultOutput);
            assert_eq!(
                crate::own_policies(&engine).wait_rules.mechanism("Client: ClientWrite"),
                expected,
                "{engine:?}"
            );
            assert_eq!(crate::own_policies(&engine).wait_rules.mechanism("Client: ClientRead"), None, "{engine:?}");
        }
    }
}

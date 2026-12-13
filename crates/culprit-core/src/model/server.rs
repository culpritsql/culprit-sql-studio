#[cfg(test)]
mod tests {
    use culprit_model::ServerInfo;

    #[test]
    fn core_review_platform_refuses_a_foreign_owner_without_mutation() {
        let wire: serde_json::Value =
            serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
        let mut server: ServerInfo = serde_json::from_value(wire["server"].clone()).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let foreign = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
        let before = serde_json::to_vec(&server).unwrap();
        let expected = culprit_model::ResolvedServer::open(&server, foreign).err().unwrap();
        let error =
            server.set_platform_in(Some(culprit_model::platform::Platform::AzureDatabase), foreign).unwrap_err();
        assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap());
        assert_eq!(serde_json::to_vec(&server).unwrap(), before);
    }

    #[test]
    fn scoped_platform_label_matches_saved_for_each_engine() {
        let mut expected = [
            "5800351063aeb5ae41eb4f2a5d7f1264f5abf0cbabd45a269ee32ee8f1395d24",
            "2f79533e89435fb3a5be1d851e85bf9600eb741ebccef3ac9e08f059f5512140",
            "2b7a9b466a85747987995b2060cfe4054182a2a025289aeee4fd9a328e2478a8",
            "78c806fe61004fe19c75dfe313344f6976d9bc2903f677dea4a4d2c9bf990c80",
            "c5426951af059dda97698889bb9d969903a463c1e27b23381802b490beb30a11",
            "f371e062de1ba28853665a809e1c394c41233a1f85f321bd397939a08ae09c89",
            "5de9a794c0403a327be4fb796c6a682ca28822008b8280b225c47921a6e1bc95",
            "7861a57369da2cf95c938748d24ede471355d0a5bced45ca36dc6204c1db9f66",
            "c7a7573fa4a0beda2f66a7669757e6d1f779c6a8a2a91f386a2acbf43e725bc7",
            "d42f58d15e040c45b14f3bd9e887eaf648812bc98b594f31b205677822540ad2",
            "1273039f8d8cda3a6de715332fc24cd944d19529154b4f0fdf082674619597c1",
            "cced0b996ccdc53aee8dd384029fc3763b72ba43d6b1df986623776938a0f992",
            "643356a6eef21f1c0c414e60121afc4e819c428206f52de867a67068a4402a82",
            "ba9cb5f8c96e5d13d8dab941788451f67f9cf3ddf4aa4b6074ae422666ed6888",
            "6b9521a358b06230e345edad5c8507e4b2d5ca6ec429f4be61fd58a7eca36466",
            "efaafa996b1f9de71117e96507893f828d0c7906f4e8c83f0fc63dfe9972e808",
            "9d8641c2b5f1fccf77943464e5f13a7feaf08fd2d7d7346cfa6a90c9caaf63fe",
            "16152f43f55800a4f3c4adc5554d557bafa0fb58082fe9daf75fcb6eb067cebd",
        ]
        .into_iter();
        let wire: serde_json::Value =
            serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
        let server: ServerInfo = serde_json::from_value(wire["server"].clone()).unwrap();
        for owner in culprit_portable_roster::builtin_roster().engines() {
            let mut scoped = server.clone();
            scoped.engine = owner.id();
            for platform in [
                Some(culprit_model::platform::Platform::AzureDatabase),
                Some(culprit_model::platform::Platform::AmazonRds),
                None,
            ] {
                scoped.set_platform_in(platform, owner).unwrap();
                assert_eq!(
                    culprit_model::plan::digest(&serde_json::to_vec(&serde_json::to_value(&scoped).unwrap()).unwrap()),
                    expected.next().unwrap()
                );
            }
        }
        assert!(expected.next().is_none());
    }
}

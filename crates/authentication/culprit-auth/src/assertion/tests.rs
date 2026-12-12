use super::{MAX_ASSERTION_BYTES, read_workload_assertion};
use std::fs;

#[test]
fn the_stream_limit_and_graphic_token_syntax_are_shared_by_workload_providers() {
    let volume = tempfile::tempdir().unwrap();
    let path = volume.path().join("assertion-private-path");
    assert!(read_workload_assertion(&path).is_err());
    assert!(read_workload_assertion(volume.path()).is_err());
    assert!(read_workload_assertion(std::path::Path::new("relative")).is_err());
    fs::write(&path, vec![b'a'; MAX_ASSERTION_BYTES as usize]).unwrap();
    assert_eq!(read_workload_assertion(&path).unwrap().expose_secret().len(), MAX_ASSERTION_BYTES as usize);
    for invalid in [
        vec![b'a'; MAX_ASSERTION_BYTES as usize + 1],
        vec![0xff],
        b" \n".to_vec(),
        b"private token".to_vec(),
        b"private\0token".to_vec(),
        "private\u{2009}token".as_bytes().to_vec(),
    ] {
        fs::write(&path, invalid).unwrap();
        let error = read_workload_assertion(&path).err().unwrap();
        assert_eq!(format!("{error:?}"), "AssertionUnavailable");
    }
}

#[cfg(unix)]
mod projection {
    use super::{fs, read_workload_assertion};
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn reopening_tracks_an_atomic_generation_swap_and_refuses_a_missing_generation() {
        let volume = tempfile::tempdir().unwrap();
        let root = volume.path();
        let path = root.join("token");
        symlink("..data/token", &path).unwrap();
        assert!(read_workload_assertion(&path).is_err());
        for version in ["first", "second"] {
            fs::create_dir(root.join(version)).unwrap();
            fs::write(root.join(version).join("token"), format!("{version}\r\n")).unwrap();
            symlink(version, root.join("..data-new")).unwrap();
            fs::rename(root.join("..data-new"), root.join("..data")).unwrap();
            assert_eq!(read_workload_assertion(&path).unwrap().expose_secret(), version);
        }
    }

    #[test]
    fn links_cannot_leave_the_mount_or_recurse_indefinitely() {
        let volume = tempfile::tempdir().unwrap();
        let root = volume.path().join("projection");
        fs::create_dir(&root).unwrap();
        let outside = volume.path().join("outside");
        fs::write(&outside, "fixture").unwrap();
        symlink(volume.path(), root.join("alias")).unwrap();
        symlink("second", root.join("first")).unwrap();
        symlink("third", root.join("second")).unwrap();
        fs::write(root.join("third"), "fixture").unwrap();
        let path = root.join("token");
        for target in [
            outside,
            "../outside".into(),
            root.join("../outside"),
            "alias/outside".into(),
            "token".into(),
            "first".into(),
            root.clone(),
        ] {
            symlink(target, &path).unwrap();
            assert!(read_workload_assertion(&path).is_err());
            fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn writable_shared_projection_directories_and_targets_are_refused() {
        let volume = tempfile::tempdir().unwrap();
        let root = volume.path();
        let token = root.join("token");
        let target = root.join("source");
        fs::write(&target, "fixture").unwrap();
        symlink(&target, &token).unwrap();
        assert!(read_workload_assertion(&token).is_ok());
        fs::set_permissions(&target, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(read_workload_assertion(&token).is_err());
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(root, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(read_workload_assertion(&token).is_err());
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

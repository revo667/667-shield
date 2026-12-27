use shield667::safe_open::launch;
use std::path::Path;

#[test]
fn rejects_relative_names_and_unsupported_types_before_launch() {
    assert!(launch(Path::new("example.exe")).is_err());
    let dir = tempfile::tempdir().unwrap();
    for file in ["example.zip", "example.exe.cmd", "example.bat", "example"] {
        let path = dir.path().join(file);
        std::fs::write(&path, "fake file").unwrap();
        assert!(launch(&path).is_err());
    }
}

#[cfg(windows)]
#[test]
fn rejects_network_paths_and_alternate_streams() {
    for name in [r"\\localhost\C$\test.exe", r"C:\test.txt:game.exe"] {
        assert!(launch(Path::new(name)).is_err());
    }
}

#[cfg(not(windows))]
#[test]
fn no_fallback_outside_windows() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["test.EXE", "test.JaR"] {
        assert!(launch(&dir.path().join(name))
            .unwrap_err()
            .to_string()
            .contains("Windows"));
    }
}

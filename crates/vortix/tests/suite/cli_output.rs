//! What the CLI prints, run as a fresh process against an empty config directory.

use std::process::{Command, Output};

fn vortix(config_dir: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vortix"))
        .arg("-C")
        .arg(config_dir)
        .args(args)
        .output()
        .expect("spawn vortix")
}

#[test]
fn usage_errors_under_json_print_the_error_envelope() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        &["--json", "show"][..],
        &["show", "--json"],
        &["-j", "list", "--sort", "size"],
        &["--json", "import", "a.conf", "b.conf"],
    ] {
        let out = vortix(dir.path(), args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let json: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{args:?}: stdout is not JSON ({e}): {out:?}"));
        assert_eq!(json["ok"], false, "{args:?}");
        assert_eq!(json["error"]["code"], "usage", "{args:?}");
    }
    let text = vortix(dir.path(), &["show"]);
    assert_eq!(text.status.code(), Some(2));
    assert!(text.stdout.is_empty());
}

#[test]
fn names_only_prints_no_prose_when_nothing_matches() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        &["list", "--names-only"][..],
        &["list", "-1", "--protocol", "netbird"],
    ] {
        let out = vortix(dir.path(), args);
        assert!(out.status.success(), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}: {out:?}");
    }
}

#[test]
fn a_profile_name_with_a_line_break_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let body = "client\ndev tun\nproto udp\nremote 192.0.2.1 1194\n";
    let broken = source.path().join("a\nb.ovpn");
    std::fs::write(&broken, body).unwrap();
    let out = vortix(dir.path(), &["import", broken.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Rename the file"));

    let plain = source.path().join("work.ovpn");
    std::fs::write(&plain, body).unwrap();
    assert!(vortix(dir.path(), &["import", plain.to_str().unwrap()])
        .status
        .success());
    let out = vortix(dir.path(), &["rename", "work", "a\nb"]);
    assert_eq!(out.status.code(), Some(1));
    let listed = vortix(dir.path(), &["list", "--names-only"]);
    assert_eq!(String::from_utf8_lossy(&listed.stdout), "work\n");
}

#[test]
fn importing_a_profile_says_how_to_connect_it() {
    let dir = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("work.ovpn");
    std::fs::write(&file, "client\ndev tun\nproto udp\nremote 192.0.2.1 1194\n").unwrap();
    let out = vortix(dir.path(), &["import", file.to_str().unwrap()]);
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Next: sudo vortix") && stdout.contains("up work"),
        "{stdout}"
    );
}

#[test]
fn a_profile_typed_as_its_file_or_in_another_case_is_suggested() {
    let dir = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("work.ovpn");
    std::fs::write(&file, "client\ndev tun\nproto udp\nremote 192.0.2.1 1194\n").unwrap();
    assert!(vortix(dir.path(), &["import", file.to_str().unwrap()])
        .status
        .success());
    for typed in ["./work.ovpn", "Work"] {
        let out = vortix(dir.path(), &["show", typed]);
        assert_eq!(out.status.code(), Some(3), "{typed}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Did you mean 'work'?"), "{typed}: {stderr}");
    }
}

#[test]
fn a_folder_imports_every_profile_in_name_order() {
    let dir = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    for file in ["e.ovpn", "b.ovpn", "d.ovpn", "a.ovpn", "c.ovpn", "f.OVPN"] {
        let body = "client\ndev tun\nproto udp\nremote 192.0.2.1 1194\n";
        std::fs::write(source.path().join(file), body).unwrap();
    }
    let out = vortix(dir.path(), &["import", source.path().to_str().unwrap()]);
    assert!(out.status.success(), "{out:?}");
    let printed: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("✓ ").map(str::to_string))
        .collect();
    assert_eq!(printed, ["a", "b", "c", "d", "e", "f"]);
}

#[test]
fn status_watch_into_a_pipe_prints_a_line_per_update() {
    use std::io::Read as _;
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_vortix"))
        .arg("-C")
        .arg(dir.path())
        .args(["status", "--watch", "--interval", "1"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2500));
    child.kill().unwrap();
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child.wait().unwrap();
    assert!(!out.contains('\r'), "{out:?}");
    assert!(out.lines().count() >= 2, "{out:?}");
}

#[test]
fn info_names_a_journal_that_exists() {
    let dir = tempfile::tempdir().unwrap();
    let info = |dir: &std::path::Path| -> serde_json::Value {
        serde_json::from_slice(&vortix(dir, &["--json", "info"]).stdout).unwrap()
    };
    assert!(info(dir.path())["data"].get("journal_session").is_none());
    let sessions = dir.path().join("sessions");
    std::fs::create_dir_all(&sessions).unwrap();
    let journal = sessions.join("2026-01-01T000000Z-1.jsonl");
    std::fs::write(&journal, "").unwrap();
    let named = info(dir.path())["data"]["journal_session"]
        .as_str()
        .map(|path| std::fs::canonicalize(path).unwrap());
    assert_eq!(named, Some(std::fs::canonicalize(journal).unwrap()));
}

#[test]
fn renaming_a_profile_to_its_own_name_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let plain = source.path().join("work.ovpn");
    std::fs::write(&plain, "client\ndev tun\nremote 192.0.2.1 1194\n").unwrap();
    assert!(vortix(dir.path(), &["import", plain.to_str().unwrap()])
        .status
        .success());
    let out = vortix(dir.path(), &["rename", "work", "work"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let listed = vortix(dir.path(), &["list", "--names-only"]);
    assert_eq!(String::from_utf8_lossy(&listed.stdout), "work\n");
}

#[test]
fn autoconnect_off_ignores_case() {
    let dir = tempfile::tempdir().unwrap();
    let code = |off| vortix(dir.path(), &["autoconnect", off]).status.code();
    assert_ne!(code("off"), Some(3));
    assert_eq!(code("OFF"), code("off"));
    assert_eq!(code("Off"), code("off"));
}

#[test]
fn show_and_list_give_the_same_profile_id() {
    let dir = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let plain = source.path().join("work.ovpn");
    std::fs::write(&plain, "client\ndev tun\nremote 192.0.2.1 1194\n").unwrap();
    assert!(vortix(dir.path(), &["import", plain.to_str().unwrap()])
        .status
        .success());
    let json = |args: &[&str]| -> serde_json::Value {
        serde_json::from_slice(&vortix(dir.path(), args).stdout).unwrap()
    };
    let listed = json(&["--json", "list"])["data"][0]["profile_id"].clone();
    assert!(listed.is_string(), "{listed}");
    assert_eq!(
        json(&["--json", "show", "work"])["data"]["profile_id"],
        listed
    );
}

#[test]
fn update_names_how_an_npm_or_downloaded_copy_updates() {
    let dir = tempfile::tempdir().unwrap();
    for (sub, expected) in [
        (
            "node_modules/@harry-kp/vortix/vendor/x",
            "npm install -g @harry-kp/vortix@latest",
        ),
        ("downloads", "releases/latest"),
    ] {
        let bin = dir.path().join(sub).join("vortix");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_vortix"), &bin).unwrap();
        // A test thread forking meanwhile can hold the copy open for writing until it execs.
        let out = (0..50)
            .find_map(|_| {
                match Command::new(&bin)
                    .arg("-C")
                    .arg(dir.path())
                    .arg("update")
                    .output()
                {
                    Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        None
                    }
                    other => Some(other.unwrap()),
                }
            })
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(expected), "{sub}: {stderr}");
    }
}

#[test]
fn a_config_error_names_the_subcommand_that_was_run() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "tick_rate = \"x\"\n").unwrap();
    let out = vortix(dir.path(), &["--json", "list"]);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["ok"], false);
    assert_eq!(json["command"], "list");
}

#[test]
fn importing_an_unreadable_path_suggests_sudo() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let locked = source.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    let file = source.path().join("work.ovpn");
    std::fs::write(&file, "client\nremote 192.0.2.1 1194\n").unwrap();
    for path in [&locked, &file] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(path).is_ok() {
            return; // root reads it anyway
        }
        let out = vortix(dir.path(), &["import", path.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Re-run with: sudo"), "{stderr}");
    }
}

#[test]
fn a_profile_saved_with_a_byte_order_mark_imports_without_it() {
    let dir = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("wg0.conf");
    std::fs::write(
        &file,
        "\u{feff}[Interface]\nPrivateKey = a2V5\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = a2V5\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n",
    )
    .unwrap();
    let out = vortix(dir.path(), &["import", file.to_str().unwrap()]);
    assert!(out.status.success(), "{out:?}");
    let stored = std::fs::read(dir.path().join("profiles/wg0.conf")).unwrap();
    assert!(stored.starts_with(b"[Interface]"));
}

#[test]
fn a_sessions_path_that_is_a_file_is_named_and_quiet_hides_it() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("sessions"), "").unwrap();
    let out = vortix(dir.path(), &["list"]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&dir.path().join("sessions").display().to_string()),
        "{stderr}"
    );
    let quiet = vortix(dir.path(), &["-q", "list"]);
    assert!(quiet.stderr.is_empty(), "{quiet:?}");
}

#[test]
fn quiet_hides_the_downgrade_warning() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("state-version"), "999.0.0\n").unwrap();
    assert!(String::from_utf8_lossy(&vortix(dir.path(), &["list"]).stderr).contains("999.0.0"));
    let quiet = vortix(dir.path(), &["-q", "list"]);
    assert!(quiet.stderr.is_empty(), "{quiet:?}");
}

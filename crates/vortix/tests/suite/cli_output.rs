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

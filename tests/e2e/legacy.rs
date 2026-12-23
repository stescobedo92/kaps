//! The 0.1.0 on-disk format must stay readable.
use crate::util::*;
use std::path::Path;

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name).to_str().unwrap().into()
}

#[test]
fn decrypts_a_vault_written_by_0_1_0() {
    let d = Dir::new();
    let run =
        kaps(&["decrypt", "-i", &fixture("v1-vault"), "-o", &d.s("out"), "-p", "Fixture-Passw0rd"]).ok();
    assert_same_tree(Path::new(&fixture("v1-plain")), &d.path("out"));
    assert!(run.stderr.contains("0.1.0"), "should advise re-encrypting: {}", run.stderr);
}

#[test]
fn wrong_password_on_a_0_1_0_vault_writes_nothing() {
    let d = Dir::new();
    kaps(&["decrypt", "-i", &fixture("v1-vault"), "-o", &d.s("out")]).fails(3);
    assert!(!d.path("out").exists());
}

#[test]
fn new_commands_explain_how_to_upgrade_a_0_1_0_vault() {
    let out = kaps(&["verify", "-i", &fixture("v1-vault")]).fails(5);
    assert!(out.stderr.contains("kaps decrypt"), "{}", out.stderr);
}

#[test]
fn a_foreign_or_damaged_file_does_not_block_the_others() {
    let d = Dir::new();
    for (path, data) in tree(Path::new(&fixture("v1-vault"))) {
        if let Some(data) = data {
            d.write(&format!("vault/{path}"), data);
        }
    }
    d.write("vault/desktop.ini", "added by the system");
    let args = ["decrypt", "-i", &d.s("vault"), "-o", &d.s("out"), "-p", "Fixture-Passw0rd"];
    let out = kaps(&args).fails(4);
    assert!(out.stderr.contains("desktop.ini"), "{}", out.stderr);
    assert_same_tree(Path::new(&fixture("v1-plain")), &d.path("out"));
}

#[test]
fn never_restores_inside_a_0_1_0_vault() {
    let inside = Path::new(&fixture("v1-vault")).join("restored-here");
    let args =
        ["decrypt", "-i", &fixture("v1-vault"), "-o", inside.to_str().unwrap(), "-p", "Fixture-Passw0rd"];
    let code = kaps(&args).code;
    let created = inside.exists();
    let _ = std::fs::remove_dir_all(&inside);
    assert!(code == 2 && !created, "exit {code}");
}

#[test]
fn links_in_a_0_1_0_vault_are_reported() {
    let d = Dir::new();
    for (path, data) in tree(Path::new(&fixture("v1-vault"))) {
        if let Some(data) = data {
            d.write(&format!("vault/{path}"), data);
        }
    }
    std::fs::rename(d.path("vault/sub"), d.path("moved")).unwrap();
    link_dir(&d.path("moved"), &d.path("vault/sub"));
    let args = ["decrypt", "-i", &d.s("vault"), "-o", &d.s("out"), "-p", "Fixture-Passw0rd"];
    let out = kaps(&args).fails(4);
    assert!(out.stderr.contains("sub"), "{}", out.stderr);
}

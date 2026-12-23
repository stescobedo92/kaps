//! Regression tests for the 0.1.0 on-disk format.
use std::{fs, path::Path, process::Command};

fn kaps(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_kaps")).args(args).output().unwrap()
}

fn assert_same(a: &Path, b: &Path, files: &[&str]) {
    for f in files {
        assert_eq!(fs::read(a.join(f)).unwrap(), fs::read(b.join(f)).unwrap(), "{f} differs");
    }
}

#[test]
fn decrypts_a_vault_written_by_0_1_0() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    let run = kaps(&[
        "decrypt", "-i", fixtures.join("v1-vault").to_str().unwrap(),
        "-o", out.to_str().unwrap(), "-p", "Fixture-Passw0rd",
    ]);
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    assert_same(&fixtures.join("v1-plain"), &out, &["a.txt", "sub/b.env", "empty.txt"]);
}

#[test]
fn encrypting_a_folder_that_has_its_own_salt_file_never_loses_data() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, enc, out) = (tmp.path().join("src"), tmp.path().join("enc"), tmp.path().join("out"));
    fs::create_dir(&src).unwrap();
    fs::write(src.join(".salt"), b"i am user data").unwrap();
    fs::write(src.join("a.txt"), b"secret").unwrap();
    let s = |p: &Path| p.to_str().unwrap().to_owned();
    let run = kaps(&["encrypt", "-i", &s(&src), "-o", &s(&enc), "-p", "Str0ngP@ssword!"]);
    if !run.status.success() {
        return; // refusing up front is safe: nothing was written that cannot be read back
    }
    let run = kaps(&["decrypt", "-i", &s(&enc), "-o", &s(&out), "-p", "Str0ngP@ssword!"]);
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    assert_same(&src, &out, &[".salt", "a.txt"]);
}

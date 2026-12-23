use crate::util::*;
use std::fs;

fn sample() -> Dir {
    let d = Dir::new();
    d.write("src/a.txt", "top secret text");
    d.write("src/sub/b.env", "TOKEN=1");
    d.write("src/sub/deep/ñandú 漢字.txt", "unicode");
    d.write("src/empty.bin", "");
    fs::create_dir_all(d.path("src/empty-dir/nested")).unwrap();
    d
}

fn encrypt(d: &Dir, extra: &[&str]) {
    let (src, vault) = (d.s("src"), d.s("vault"));
    let mut args = vec!["encrypt", "-i", &src, "-o", &vault];
    args.extend(extra);
    kaps(&args).ok();
}

fn decrypt(d: &Dir) -> Out {
    kaps(&["decrypt", "-i", &d.s("vault"), "-o", &d.s("out")])
}

#[test]
fn restores_the_exact_tree() {
    let d = sample();
    encrypt(&d, &[]);
    decrypt(&d).ok();
    assert_same_tree(&d.path("src"), &d.path("out"));
}

#[test]
fn restores_files_around_the_chunk_size() {
    let d = Dir::new();
    for n in [1usize, 65_535, 65_536, 65_537, 131_072, 300_000] {
        d.write(&format!("src/{n}.bin"), (0..n).map(|i| (i % 251) as u8).collect::<Vec<_>>());
    }
    encrypt(&d, &[]);
    decrypt(&d).ok();
    assert_same_tree(&d.path("src"), &d.path("out"));
}

#[test]
fn restores_modification_times() {
    let d = sample();
    set_mtime(&d.path("src/a.txt"), 1_500_000_000);
    encrypt(&d, &[]);
    decrypt(&d).ok();
    assert_eq!(mtime(&d.path("out/a.txt")), 1_500_000_000);
}

#[cfg(unix)]
#[test]
fn restores_unix_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let d = sample();
    for (f, mode) in [("a.txt", 0o640), ("sub/b.env", 0o755)] {
        fs::set_permissions(d.path("src").join(f), fs::Permissions::from_mode(mode)).unwrap();
    }
    encrypt(&d, &[]);
    decrypt(&d).ok();
    let mode = |f: &str| fs::metadata(d.path("out").join(f)).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode("a.txt"), mode("sub/b.env")), (0o640, 0o755));
}

#[test]
fn source_names_can_never_clash_with_vault_files() {
    let d = Dir::new();
    d.write("src/.salt", "mine");
    d.write("src/kaps.vault", "mine too");
    d.write("src/kaps.index", "and mine");
    d.write("src/foo", "a file");
    d.write("src/foo.kaps/x", "a folder named like the encrypted file");
    encrypt(&d, &[]);
    decrypt(&d).ok();
    assert_same_tree(&d.path("src"), &d.path("out"));
}

#[test]
fn keeps_names_visible_but_never_contents() {
    let d = sample();
    encrypt(&d, &[]);
    let t = tree(&d.path("vault"));
    assert!(t.contains_key("sub/b.env.kaps"), "{:?}", t.keys());
    let leaked = t.values().flatten().any(|v| v.windows(10).any(|w| w == b"top secret"));
    assert!(!leaked);
}

#[test]
fn hide_names_leaves_no_trace_of_names() {
    let d = sample();
    encrypt(&d, &["--hide-names"]);
    for (path, data) in tree(&d.path("vault")) {
        for name in ["a.txt", "b.env", "deep", "empty"] {
            assert!(!path.contains(name), "{path}");
            assert!(!data.iter().any(|v| v.windows(name.len()).any(|w| w == name.as_bytes())), "{path}");
        }
    }
    decrypt(&d).ok();
    assert_same_tree(&d.path("src"), &d.path("out"));
}

#[test]
fn wrong_password_is_exit_3_and_writes_nothing() {
    let d = sample();
    encrypt(&d, &[]);
    let out = kaps_as(OTHER, &["decrypt", "-i", &d.s("vault"), "-o", &d.s("out")], b"").fails(3);
    assert!(out.stderr.contains("wrong password"), "{}", out.stderr);
    assert!(!d.path("out").exists());
}

#[test]
fn tampered_file_is_exit_4_and_the_rest_is_still_restored() {
    let d = sample();
    encrypt(&d, &[]);
    d.flip_byte("vault/a.txt.kaps", 45);
    let out = decrypt(&d).fails(4);
    assert!(out.stderr.contains("a.txt"), "{}", out.stderr);
    assert!(!d.path("out/a.txt").exists());
    assert_eq!(d.read("out/sub/b.env"), b"TOKEN=1");
}

#[test]
fn detects_truncated_swapped_replayed_and_missing_files() {
    let d = Dir::new();
    d.write("src/one", vec![1u8; 200_000]);
    d.write("src/two", vec![2u8; 200_000]);
    encrypt(&d, &[]);
    let (one, two) = (d.read("vault/one.kaps"), d.read("vault/two.kaps"));
    let verify = || kaps(&["verify", "-i", &d.s("vault")]);
    verify().ok();

    // cut exactly at a chunk boundary: magic + salt + two sealed chunks
    fs::write(d.path("vault/one.kaps"), &one[..6 + 32 + 2 * (65_536 + 16)]).unwrap();
    verify().fails(4);

    fs::write(d.path("vault/one.kaps"), &two).unwrap();
    fs::write(d.path("vault/two.kaps"), &one).unwrap();
    verify().fails(4);

    fs::write(d.path("vault/one.kaps"), &one).unwrap();
    fs::write(d.path("vault/two.kaps"), &two).unwrap();
    verify().ok();

    d.write("src/one", vec![9u8; 200_001]);
    kaps(&["sync", "-i", &d.s("src"), "-o", &d.s("vault")]).ok();
    fs::write(d.path("vault/one.kaps"), &one).unwrap(); // an authentic but older version
    verify().fails(4);

    fs::remove_file(d.path("vault/one.kaps")).unwrap();
    assert!(verify().fails(4).stderr.contains("one"));
}

#[test]
fn verify_reports_results_as_json() {
    let d = sample();
    encrypt(&d, &[]);
    let v = kaps(&["verify", "-i", &d.s("vault"), "--json"]).ok().json();
    assert_eq!((&v["status"], &v["files"]), (&"ok".into(), &4.into()));

    d.write("vault/stray.kaps", "junk");
    let v = kaps(&["verify", "-i", &d.s("vault"), "--json"]).ok().json();
    assert_eq!(v["unknown"][0], "stray.kaps");

    d.flip_byte("vault/a.txt.kaps", 45);
    let v = kaps(&["verify", "-i", &d.s("vault"), "--json"]).fails(4).json();
    assert_eq!(v["status"], "error");
    assert_eq!(v["error"]["kind"], "integrity");
    assert_eq!(v["error"]["files"][0], "a.txt");
}

#[test]
fn tampered_header_is_detected() {
    let d = sample();
    let key = d.s("id.key");
    let public = kaps(&["keygen", "-o", &key]).ok().text();
    encrypt(&d, &["-r", public.trim(), "--with-password"]);
    let mut header: serde_json::Value = serde_json::from_slice(&d.read("vault/kaps.vault")).unwrap();
    header["slots"].as_array_mut().unwrap().retain(|s| s["type"] == "password");
    fs::write(d.path("vault/kaps.vault"), header.to_string()).unwrap();
    decrypt(&d).fails(4);
}

#[test]
fn encrypt_refuses_a_folder_that_already_has_content() {
    let d = sample();
    d.write("vault/keep.txt", "mine");
    kaps(&["encrypt", "-i", &d.s("src"), "-o", &d.s("vault")]).fails(2);
    assert_eq!(tree(&d.path("vault")).len(), 1);
}

#[test]
fn decrypt_overwrites_only_with_force() {
    let d = sample();
    encrypt(&d, &[]);
    d.write("out/a.txt", "my local edits");
    decrypt(&d).fails(2);
    assert_eq!(tree(&d.path("out")).len(), 1, "must not write anything before failing");
    kaps(&["decrypt", "-i", &d.s("vault"), "-o", &d.s("out"), "--force"]).ok();
    assert_same_tree(&d.path("src"), &d.path("out"));
}

#[test]
fn honours_kapsignore_and_exclude() {
    let d = sample();
    d.write("src/.kapsignore", "node_modules/\n*.log\n!keep.log\n");
    d.write("src/node_modules/x/index.js", "x");
    d.write("src/debug.log", "x");
    d.write("src/keep.log", "x");
    d.write("src/cache/tmp.bin", "x");
    d.write("src/.gitignore", "a.txt\n"); // must have no effect
    encrypt(&d, &["--exclude", "cache/"]);
    decrypt(&d).ok();
    let t = tree(&d.path("out"));
    for f in ["a.txt", "keep.log", ".kapsignore", ".gitignore"] {
        assert!(t.contains_key(f), "{f} missing");
    }
    for f in ["node_modules", "debug.log", "cache"] {
        assert!(!t.contains_key(f), "{f} should be ignored");
    }
}

#[test]
fn dry_run_lists_files_and_writes_nothing() {
    let d = sample();
    let args = ["encrypt", "-i", &d.s("src"), "-o", &d.s("vault"), "--dry-run"];
    let out = kaps_as("", &args, b"").ok(); // no password needed
    assert!(out.text().contains("sub/b.env"), "{}", out.text());
    assert!(!d.path("vault").exists());
}

#[test]
fn vault_inside_the_source_does_not_encrypt_itself() {
    let d = sample();
    let vault = d.s("src/vault");
    kaps(&["encrypt", "-i", &d.s("src"), "-o", &vault]).ok();
    let v = kaps(&["sync", "-i", &d.s("src"), "-o", &vault, "--json"]).ok().json();
    assert_eq!((&v["added"], &v["unchanged"]), (&0.into(), &4.into()));
}

#[test]
fn reads_the_password_from_file_and_flag() {
    let d = sample();
    d.write("pw", format!("{PASS}\r\n"));
    let (src, vault, pw) = (d.s("src"), d.s("vault"), d.s("pw"));
    kaps_as("", &["encrypt", "-i", &src, "-o", &vault, "--password-file", &pw], b"").ok();
    let out = kaps_as("", &["verify", "-i", &vault, "-p", PASS], b"").ok();
    assert!(out.stderr.contains("history"), "should warn about -p: {}", out.stderr);
}

#[test]
fn without_a_terminal_a_missing_password_is_a_clear_error() {
    let d = sample();
    let out = kaps_as("", &["encrypt", "-i", &d.s("src"), "-o", &d.s("vault")], b"").fails(2);
    assert!(out.stderr.contains("KAPS_PASSWORD"), "{}", out.stderr);
    assert!(!d.path("vault").exists());
}

#[test]
fn weak_passwords_are_rejected_when_encrypting() {
    let d = sample();
    let out = kaps_as("short", &["encrypt", "-i", &d.s("src"), "-o", &d.s("vault")], b"").fails(2);
    assert!(out.stderr.contains("12 characters"), "{}", out.stderr);
}

#[test]
fn json_reports_success_and_failure_on_stdout() {
    let d = sample();
    let v = kaps(&["encrypt", "-i", &d.s("src"), "-o", &d.s("vault"), "--json"]).ok().json();
    assert_eq!((&v["command"], &v["status"], &v["added"]), (&"encrypt".into(), &"ok".into(), &4.into()));
    let v =
        kaps_as(OTHER, &["decrypt", "-i", &d.s("vault"), "-o", &d.s("out"), "--json"], b"").fails(3).json();
    assert_eq!((&v["error"]["kind"], &v["error"]["code"]), (&"credentials".into(), &3.into()));
}

#[test]
fn list_shows_contents_of_a_vault_with_hidden_names() {
    let d = sample();
    encrypt(&d, &["--hide-names"]);
    let out = kaps(&["list", "-i", &d.s("vault")]).ok().text();
    assert!(out.contains("sub/b.env"), "{out}");
    let v = kaps(&["list", "-i", &d.s("vault"), "--json"]).ok().json();
    assert_eq!(v["files"][0]["path"], "a.txt");
    assert_eq!(v["files"][0]["size"], 15);
}

#[test]
fn verbose_prints_each_file() {
    let d = sample();
    let out = kaps(&["encrypt", "-i", &d.s("src"), "-o", &d.s("vault"), "--verbose"]).ok();
    assert!(out.stderr.contains("sub/b.env"), "{}", out.stderr);
}

#[test]
fn names_that_clash_only_on_some_systems_are_safe() {
    let d = Dir::new();
    d.write("src/a", "file");
    d.write("src/A.KAPS/x", "folder with the encrypted name in capitals");
    d.write("src/b", "file");
    d.write("src/b.kaps.tmp/x", "folder with the temporary name");
    for reserved in ["kaps.vault", "kaps.index", "kaps.index.next", "Kaps.Lock"] {
        d.write(&format!("src/{reserved}/x"), "folder named like a vault file");
    }
    encrypt(&d, &[]);
    kaps(&["verify", "-i", &d.s("vault")]).ok();
    d.write("src/b", "changed file");
    kaps(&["sync", "-i", &d.s("src"), "-o", &d.s("vault")]).ok();
    decrypt(&d).ok();
    assert_same_tree(&d.path("src"), &d.path("out"));
}

#[test]
fn never_restores_inside_the_vault() {
    let d = sample();
    encrypt(&d, &[]);
    for out in ["vault/new", "vault/new/deeper", "vault"] {
        kaps(&["decrypt", "-i", &d.s("vault"), "-o", &d.s(out)]).fails(2);
    }
    assert!(!d.path("vault/new").exists());
}

#[cfg(windows)]
#[test]
fn files_are_not_marked_as_temporary() {
    use std::os::windows::fs::MetadataExt;
    let d = sample();
    encrypt(&d, &[]);
    decrypt(&d).ok();
    for f in ["vault/kaps.vault", "vault/kaps.index", "vault/a.txt.kaps", "out/a.txt"] {
        assert_eq!(fs::metadata(d.path(f)).unwrap().file_attributes() & 0x100, 0, "{f}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_result_that_cannot_be_written_is_an_error() {
    let d = sample();
    encrypt(&d, &[]);
    let full = fs::File::options().write(true).open("/dev/full").unwrap();
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_kaps"))
        .args(["list", "-i", &d.s("vault")])
        .env("KAPS_PASSWORD", PASS)
        .stdout(full)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
}

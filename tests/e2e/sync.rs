use crate::util::*;
use std::fs;

fn setup() -> Dir {
    let d = Dir::new();
    for f in ["same", "edited", "gone"] {
        set_mtime(&d.write(&format!("src/{f}"), format!("{f} v1")), 1_600_000_000);
    }
    kaps(&["encrypt", "-i", &d.s("src"), "-o", &d.s("vault")]).ok();
    d
}

fn sync(d: &Dir, extra: &[&str]) -> Out {
    let (src, vault) = (d.s("src"), d.s("vault"));
    let mut args = vec!["sync", "-i", &src, "-o", &vault, "--json"];
    args.extend(extra);
    kaps(&args)
}

fn counts(v: &serde_json::Value) -> [u64; 4] {
    ["added", "updated", "unchanged", "removed"].map(|k| v[k].as_u64().unwrap())
}

fn change(d: &Dir) {
    d.write("src/edited", "edited v2, longer");
    d.write("src/new/file", "new");
    fs::remove_file(d.path("src/gone")).unwrap();
}

#[test]
fn only_touches_what_changed() {
    let d = setup();
    let before = d.read("vault/same.kaps");
    change(&d);
    let v = sync(&d, &[]).ok().json();
    assert_eq!(counts(&v), [1, 1, 1, 0]);
    assert_eq!(v["missing"][0], "gone");
    assert!(d.read("vault/same.kaps") == before, "unchanged file was rewritten");
    assert_eq!(counts(&sync(&d, &[]).ok().json()), [0, 0, 3, 0]);
}

#[test]
fn keeps_deleted_files_unless_asked() {
    let d = setup();
    change(&d);
    sync(&d, &[]).ok();
    kaps(&["decrypt", "-i", &d.s("vault"), "-o", &d.s("out1")]).ok();
    assert_eq!(d.read("out1/gone"), b"gone v1");

    assert_eq!(counts(&sync(&d, &["--delete"]).ok().json())[3], 1);
    assert!(!d.path("vault/gone.kaps").exists());
    kaps(&["decrypt", "-i", &d.s("vault"), "-o", &d.s("out2")]).ok();
    assert_same_tree(&d.path("src"), &d.path("out2"));
}

#[test]
fn works_with_hidden_names_and_leaves_no_old_versions() {
    let d = setup();
    fs::remove_dir_all(d.path("vault")).unwrap();
    kaps(&["encrypt", "-i", &d.s("src"), "-o", &d.s("vault"), "--hide-names"]).ok();
    change(&d);
    sync(&d, &["--delete"]).ok();
    let v = kaps(&["verify", "-i", &d.s("vault"), "--json"]).ok().json();
    assert_eq!((&v["files"], v["unknown"].as_array().unwrap().len()), (&3.into(), 0));
    kaps(&["decrypt", "-i", &d.s("vault"), "-o", &d.s("out")]).ok();
    assert_same_tree(&d.path("src"), &d.path("out"));
}

#[test]
fn checksum_finds_edits_that_keep_size_and_date() {
    let d = setup();
    set_mtime(&d.write("src/edited", "edited v9"), 1_600_000_000);
    assert_eq!(counts(&sync(&d, &[]).ok().json()), [0, 0, 3, 0]);
    assert_eq!(counts(&sync(&d, &["--checksum"]).ok().json()), [0, 1, 2, 0]);
}

#[test]
fn repairs_a_vault_that_lost_a_file() {
    let d = setup();
    fs::remove_file(d.path("vault/same.kaps")).unwrap();
    sync(&d, &[]).ok();
    kaps(&["verify", "-i", &d.s("vault")]).ok();
}

#[test]
fn dry_run_changes_nothing() {
    let d = setup();
    change(&d);
    let before = tree(&d.path("vault"));
    let v = sync(&d, &["--dry-run", "--delete"]).ok().json();
    assert_eq!(counts(&v), [1, 1, 1, 1]);
    assert!(tree(&d.path("vault")) == before);
}

#[test]
fn refuses_to_empty_the_vault_when_the_source_is_empty() {
    let d = setup();
    fs::remove_dir_all(d.path("src")).unwrap();
    fs::create_dir(d.path("src")).unwrap();
    sync(&d, &["--delete"]).fails(2);
    kaps(&["verify", "-i", &d.s("vault")]).ok();
}

#[test]
fn a_file_can_become_a_folder_and_back() {
    let d = setup();
    fs::remove_file(d.path("src/gone")).unwrap();
    d.write("src/gone/inner", "now a folder");
    sync(&d, &["--delete"]).ok();
    kaps(&["decrypt", "-i", &d.s("vault"), "-o", &d.s("out")]).ok();
    assert_same_tree(&d.path("src"), &d.path("out"));
    // without --delete the vault cannot hold both a file and a folder with one name
    fs::remove_dir_all(d.path("src/gone")).unwrap();
    d.write("src/gone", "a file again");
    sync(&d, &[]).ok();
    kaps(&["decrypt", "-i", &d.s("vault"), "-o", &d.s("out2")]).ok();
    assert_same_tree(&d.path("src"), &d.path("out2"));
}

#[test]
fn two_writers_cannot_use_one_vault() {
    let d = setup();
    let lock = fs::File::create(d.path("vault/kaps.lock")).unwrap();
    lock.lock().unwrap();
    let out = sync(&d, &[]).fails(1);
    assert!(out.json()["error"]["message"].as_str().unwrap().contains("another kaps"));
}

#[test]
fn rekey_changes_the_password_without_touching_data() {
    let d = setup();
    let mut before = tree(&d.path("vault"));
    d.write("new", OTHER);
    kaps(&["rekey", "-i", &d.s("vault"), "--new-password-file", &d.s("new")]).ok();
    let mut after = tree(&d.path("vault"));
    for t in [&mut before, &mut after] {
        t.remove("kaps.vault");
        t.remove("kaps.lock");
    }
    assert!(before == after, "data files must not change");
    kaps(&["verify", "-i", &d.s("vault")]).fails(3);
    kaps_as(OTHER, &["verify", "-i", &d.s("vault")], b"").ok();
}

#[test]
fn never_writes_through_links_planted_in_the_vault() {
    let d = setup();
    fs::create_dir(d.path("outside")).unwrap();
    link_dir(&d.path("outside"), &d.path("vault/sub"));
    d.write("src/sub/new", "data");
    assert_ne!(sync(&d, &[]).code, 0);
    assert_eq!(fs::read_dir(d.path("outside")).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn never_writes_through_a_planted_temporary_file() {
    let d = setup();
    let victim = d.write("victim", "precious");
    std::os::unix::fs::symlink(&victim, d.path("vault/new.kaps.tmp")).unwrap();
    d.write("src/new", "data");
    sync(&d, &[]);
    assert_eq!(d.read("victim"), b"precious");
}

#[test]
fn delete_keeps_the_backup_of_a_folder_that_became_a_link() {
    let d = setup();
    d.write("src/photos/1.jpg", "photo");
    sync(&d, &[]).ok();
    fs::rename(d.path("src/photos"), d.path("moved")).unwrap();
    link_dir(&d.path("moved"), &d.path("src/photos"));
    let v = sync(&d, &["--delete"]).ok().json();
    assert_eq!((&v["removed"], &v["missing"][0]), (&0.into(), &"photos/1.jpg".into()));
    fs::remove_dir(d.path("src/photos")).or_else(|_| fs::remove_file(d.path("src/photos"))).unwrap();
}

#[test]
fn a_removed_folder_does_not_block_a_file_that_needs_its_name() {
    let d = setup();
    d.write("src/b", "one");
    sync(&d, &[]).ok();
    d.write("src/b.kaps.tmp/x", "folder with the temporary name of b");
    sync(&d, &[]).ok();
    fs::remove_dir_all(d.path("src/b.kaps.tmp")).unwrap();
    d.write("src/b", "longer than before");
    sync(&d, &["--delete"]).ok();
    kaps(&["verify", "-i", &d.s("vault")]).ok();
}

#[test]
fn renaming_only_the_capitals_of_a_folder_keeps_the_new_version() {
    let d = setup();
    d.write("src/Docs/report", "old");
    sync(&d, &[]).ok();
    fs::rename(d.path("src/Docs"), d.path("src/docs")).unwrap();
    d.write("src/docs/report", "the new version");
    d.write("src/docs/other", "new file");
    sync(&d, &[]).ok();
    let v = kaps(&["verify", "-i", &d.s("vault"), "--json"]).ok().json();
    assert_eq!(v["unknown"].as_array().map(Vec::len), Some(0), "{v}");
    kaps(&["decrypt", "-i", &d.s("vault"), "-o", &d.s("out")]).ok();
    assert_eq!(d.read("out/docs/report"), b"the new version");
    assert_eq!(d.read("out/docs/other"), b"new file");
}

#[test]
fn a_folder_that_became_a_link_to_another_one_is_not_a_renamed_folder() {
    let d = setup();
    d.write("src/photos/1.jpg", "photo");
    d.write("src/album/1.jpg", "another picture");
    sync(&d, &[]).ok();
    fs::remove_dir_all(d.path("src/photos")).unwrap();
    link_dir(&d.path("src/album"), &d.path("src/photos"));
    for options in [&[][..], &["--delete"]] {
        let v = sync(&d, options).ok().json();
        assert_eq!((&v["removed"], &v["missing"][0]), (&0.into(), &"photos/1.jpg".into()), "{options:?}");
    }
}

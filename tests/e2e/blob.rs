use crate::util::*;
use std::fs;

#[test]
fn round_trips_a_single_file_with_its_date() {
    let d = Dir::new();
    set_mtime(&d.write("doc.pdf", vec![7u8; 150_000]), 1_400_000_000);
    kaps(&["encrypt", "-i", &d.s("doc.pdf"), "-o", &d.s("doc.pdf.kaps")]).ok();
    kaps(&["verify", "-i", &d.s("doc.pdf.kaps")]).ok();
    kaps(&["decrypt", "-i", &d.s("doc.pdf.kaps"), "-o", &d.s("back.pdf")]).ok();
    assert_eq!(d.read("doc.pdf"), d.read("back.pdf"));
    assert_eq!(mtime(&d.path("back.pdf")), 1_400_000_000);
}

#[test]
fn round_trips_through_pipes_with_clean_output() {
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    let sealed = kaps_as(PASS, &["encrypt", "-i", "-", "-o", "-"], &data).ok();
    let back = kaps_as(PASS, &["decrypt", "-i", "-", "-o", "-"], &sealed.stdout).ok();
    assert!(back.stdout == data);
}

#[test]
fn json_goes_to_stderr_when_stdout_carries_data() {
    let out = kaps_as(PASS, &["encrypt", "-i", "-", "-o", "-", "--json"], b"x").ok();
    let v: serde_json::Value = serde_json::from_str(&out.stderr).unwrap();
    assert_eq!(v["status"], "ok");
}

#[test]
fn detects_tampering_and_truncation_without_leaving_output() {
    let d = Dir::new();
    d.write("f", vec![3u8; 200_000]);
    kaps(&["encrypt", "-i", &d.s("f"), "-o", &d.s("f.kaps")]).ok();
    let good = d.read("f.kaps");
    let decrypt = || kaps(&["decrypt", "-i", &d.s("f.kaps"), "-o", &d.s("out")]);

    d.flip_byte("f.kaps", good.len() - 5);
    decrypt().fails(4);
    fs::write(d.path("f.kaps"), &good[..good.len() - (200_000 % 65_536) - 16]).unwrap();
    decrypt().fails(4);
    assert!(!d.path("out").exists());
    assert_eq!(fs::read_dir(d.0.path()).unwrap().count(), 2, "no temporary files left behind");
}

#[test]
fn never_overwrites_a_file_without_force() {
    let d = Dir::new();
    d.write("f", "data");
    d.write("f.kaps", "precious");
    kaps(&["encrypt", "-i", &d.s("f"), "-o", &d.s("f.kaps")]).fails(2);
    assert_eq!(d.read("f.kaps"), b"precious");
    kaps(&["encrypt", "-i", &d.s("f"), "-o", &d.s("f.kaps"), "--force"]).ok();
    kaps(&["verify", "-i", &d.s("f.kaps")]).ok();
}

#[test]
fn garbage_and_loose_vault_files_get_a_helpful_error() {
    let d = Dir::new();
    d.write("junk", "this is not a kaps file");
    kaps(&["decrypt", "-i", &d.s("junk"), "-o", "-"]).fails(5);
    d.write("src/a", "x");
    kaps(&["encrypt", "-i", &d.s("src"), "-o", &d.s("vault")]).ok();
    let out = kaps(&["decrypt", "-i", &d.s("vault/a.kaps"), "-o", "-"]).fails(5);
    assert!(out.stderr.contains("vault folder"), "{}", out.stderr);
}

#[test]
fn rekey_changes_the_password_of_a_file() {
    let d = Dir::new();
    d.write("f", "data");
    d.write("new", OTHER);
    kaps(&["encrypt", "-i", &d.s("f"), "-o", &d.s("f.kaps")]).ok();
    kaps(&["rekey", "-i", &d.s("f.kaps"), "--new-password-file", &d.s("new")]).ok();
    kaps(&["verify", "-i", &d.s("f.kaps")]).fails(3);
    assert_eq!(kaps_as(OTHER, &["decrypt", "-i", &d.s("f.kaps"), "-o", "-"], b"").ok().stdout, b"data");
}

#[test]
fn a_file_can_be_replaced_by_its_encrypted_version() {
    let d = Dir::new();
    d.write("f", "data");
    kaps(&["encrypt", "-i", &d.s("f"), "-o", &d.s("f"), "--force"]).ok();
    assert_ne!(d.read("f"), b"data");
    kaps(&["decrypt", "-i", &d.s("f"), "-o", &d.s("f"), "--force"]).ok();
    assert_eq!(d.read("f"), b"data");
}

use crate::util::*;

fn keygen(d: &Dir, name: &str) -> String {
    kaps_as("", &["keygen", "-o", &d.s(name)], b"").ok().text().trim().to_owned()
}

fn open(d: &Dir, key: &str) -> Out {
    kaps_as("", &["verify", "-i", &d.s("vault"), "--identity", &d.s(key)], b"")
}

#[test]
fn several_people_can_open_a_vault_without_a_password() {
    let d = Dir::new();
    d.write("src/a", "shared");
    let (ana, luis) = (keygen(&d, "ana"), keygen(&d, "luis"));
    keygen(&d, "eva");
    assert!(ana.starts_with("kaps-pub-"));
    d.write("team.txt", format!("# team\n{luis}\n\n"));
    let args = ["encrypt", "-i", &d.s("src"), "-o", &d.s("vault"), "-r", &ana, "-R", &d.s("team.txt")];
    kaps_as("", &args, b"").ok();
    open(&d, "ana").ok();
    open(&d, "luis").ok();
    open(&d, "eva").fails(3);
    let out = kaps(&["verify", "-i", &d.s("vault")]).fails(3);
    assert!(out.stderr.contains("--identity"), "{}", out.stderr);
}

#[test]
fn a_file_can_be_sent_to_a_public_key() {
    let d = Dir::new();
    let ana = keygen(&d, "ana");
    let sealed = kaps_as("", &["encrypt", "-i", "-", "-o", "-", "-r", &ana], b"hi ana").ok().stdout;
    let back = kaps_as("", &["decrypt", "-i", "-", "-o", "-", "--identity", &d.s("ana")], &sealed).ok();
    assert_eq!(back.stdout, b"hi ana");
}

#[test]
fn recipients_can_be_added_listed_and_removed() {
    let d = Dir::new();
    d.write("src/a", "x");
    let ana = keygen(&d, "ana");
    let vault = d.s("vault");
    kaps(&["encrypt", "-i", &d.s("src"), "-o", &vault]).ok();
    open(&d, "ana").fails(3);
    kaps(&["recipients", "add", "-i", &vault, "-r", &ana]).ok();
    open(&d, "ana").ok();
    let v = kaps_as("", &["recipients", "list", "-i", &vault, "--json"], b"").ok().json();
    assert_eq!((&v["password"], &v["recipients"][0]), (&true.into(), &ana.as_str().into()));
    kaps(&["recipients", "remove", "-i", &vault, "-r", &ana]).ok();
    open(&d, "ana").fails(3);
    kaps(&["verify", "-i", &vault]).ok();
}

#[test]
fn the_last_way_in_cannot_be_removed() {
    let d = Dir::new();
    d.write("src/a", "x");
    let ana = keygen(&d, "ana");
    let vault = d.s("vault");
    kaps_as("", &["encrypt", "-i", &d.s("src"), "-o", &vault, "-r", &ana], b"").ok();
    let args = ["recipients", "remove", "-i", &vault, "-r", &ana, "--identity", &d.s("ana")];
    kaps_as("", &args, b"").fails(2);
    open(&d, "ana").ok();
}

#[test]
fn mistyped_keys_and_existing_key_files_are_rejected() {
    let d = Dir::new();
    let mut ana = keygen(&d, "ana");
    kaps(&["keygen", "-o", &d.s("ana")]).fails(2);
    let typo = if &ana[12..13] == "A" { "B" } else { "A" };
    ana.replace_range(12..13, typo);
    let bad = kaps(&["encrypt", "-i", "-", "-o", "-", "-r", &ana]).fails(2);
    assert!(bad.stderr.contains("public key"), "{}", bad.stderr);
}

#[cfg(unix)]
#[test]
fn key_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let d = Dir::new();
    keygen(&d, "ana");
    let mode = std::fs::metadata(d.path("ana")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_secret_key_given_by_mistake_is_never_shown() {
    let d = Dir::new();
    let key = d.s("me.key");
    kaps(&["keygen", "-o", &key]).ok();
    let file = d.write("a", "x");
    let secret = String::from_utf8(d.read("me.key")).unwrap();
    let secret = secret.lines().find(|l| l.starts_with("kaps-secret-")).unwrap().to_owned();
    for args in [["-r", &secret], ["-R", &key]] {
        for json in [&[][..], &["--json"]] {
            let input = ["encrypt", "-i", file.to_str().unwrap(), "-o", &d.s("a.kaps")];
            let out = kaps(&[&input[..], &args, json].concat()).fails(2);
            let shown = out.stderr.clone() + &out.text();
            assert!(!shown.contains(&secret[..20]), "{shown}");
            assert!(shown.contains("secret key"), "{shown}");
        }
    }
}

#[test]
fn removing_access_warns_about_what_was_already_open() {
    let d = Dir::new();
    d.write("src/a", "x");
    let public: Vec<_> =
        ["one", "two"].map(|k| kaps(&["keygen", "-o", &d.s(k)]).ok().text().trim().to_owned()).into();
    kaps(&["encrypt", "-i", &d.s("src"), "-o", &d.s("vault"), "-r", &public[0], "-r", &public[1]]).ok();
    let id = d.s("one");
    let out = kaps(&["recipients", "remove", "-i", &d.s("vault"), "-r", &public[1], "--identity", &id]).ok();
    assert!(out.stderr.contains("create a new vault"), "{}", out.stderr);
}

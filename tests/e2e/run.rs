use crate::util::*;

fn print_env(var: &str) -> Vec<String> {
    if cfg!(windows) {
        vec!["cmd".into(), "/C".into(), format!("echo [%{var}%]")]
    } else {
        vec!["sh".into(), "-c".into(), format!("echo \"[${var}]\"")]
    }
}

fn run(args: &[&str], child: &[String]) -> Out {
    let mut all: Vec<String> = vec!["run".into()];
    all.extend(args.iter().map(|s| s.to_string()));
    all.push("--".into());
    all.extend(child.iter().cloned());
    kaps_as(PASS, &all, b"")
}

#[test]
fn injects_an_encrypted_env_file() {
    let d = Dir::new();
    d.write(".env", "# db\nexport API_KEY=\"s3cr3t value\"\nOTHER=x\n");
    kaps(&["encrypt", "-i", &d.s(".env"), "-o", &d.s(".env.kaps")]).ok();
    let out = run(&["-i", &d.s(".env.kaps")], &print_env("API_KEY")).ok();
    assert_eq!(out.text().trim(), "[s3cr3t value]");
}

#[test]
fn reads_env_files_from_a_vault_and_later_ones_win() {
    let d = Dir::new();
    d.write("src/.env", "A=default\n");
    d.write("src/prod/.env", "A=prod\n");
    kaps(&["encrypt", "-i", &d.s("src"), "-o", &d.s("vault"), "--hide-names"]).ok();
    let vault = d.s("vault");
    assert_eq!(run(&["-i", &vault], &print_env("A")).ok().text().trim(), "[default]");
    let args = ["-i", &vault, "--env-file", ".env", "--env-file", "prod/.env"];
    assert_eq!(run(&args, &print_env("A")).ok().text().trim(), "[prod]");
    let out = run(&["-i", &vault, "--env-file", "nope"], &print_env("A")).fails(125);
    assert!(out.stderr.contains("nope"), "{}", out.stderr);
}

#[test]
fn returns_the_exit_code_of_the_command() {
    let d = Dir::new();
    d.write("e", "A=1");
    kaps(&["encrypt", "-i", &d.s("e"), "-o", &d.s("e.kaps")]).ok();
    let exit7: Vec<String> =
        if cfg!(windows) { vec!["cmd", "/C", "exit 7"] } else { vec!["sh", "-c", "exit 7"] }
            .into_iter()
            .map(String::from)
            .collect();
    run(&["-i", &d.s("e.kaps")], &exit7).fails(7);
    run(&["-i", &d.s("e.kaps")], &["kaps-no-such-program".into()]).fails(127);
}

#[test]
fn does_not_pass_the_vault_password_to_the_command() {
    let d = Dir::new();
    d.write("e", "A=1");
    kaps(&["encrypt", "-i", &d.s("e"), "-o", &d.s("e.kaps")]).ok();
    let out = run(&["-i", &d.s("e.kaps")], &print_env("KAPS_PASSWORD")).ok().text();
    assert!(!out.contains(PASS));
}

#[test]
fn a_broken_env_file_names_the_line_but_never_its_content() {
    let d = Dir::new();
    d.write("e", "A=1\nhunter2-not-a-variable\n");
    kaps(&["encrypt", "-i", &d.s("e"), "-o", &d.s("e.kaps")]).ok();
    let out = run(&["-i", &d.s("e.kaps")], &print_env("A")).fails(125);
    assert!(out.stderr.contains("line 2") && !out.stderr.contains("hunter2"), "{}", out.stderr);
}

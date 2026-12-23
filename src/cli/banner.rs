use colored::Colorize;

/// Printed to stderr, and only on a terminal, so it never mixes with data.
pub fn show_banner() {
    eprintln!(
        r#"
    {}{}{}{}
     /$$
| $$
| $$   /$$  /$$$$$$   /$$$$$$   /$$$$$$$
| $$  /$$/ |____  $$ /$$__  $$ /$$_____/
| $$$$$$/   /$$$$$$$| $$  \ $$|  $$$$$$
| $$_  $$  /$$__  $$| $$  | $$ \____  $$
| $$ \  $$|  $$$$$$$| $$$$$$$/ /$$$$$$$/
|__/  \__/ \_______/| $$____/ |_______/
                    | $$
                    | $$
                    |__/
    "#,
        "▄".cyan(),
        "▀".purple(),
        "▄".cyan(),
        "▀".purple()
    );
    let title = format!(" Keep Assets Protected Securely v{} ", env!("CARGO_PKG_VERSION"));
    eprintln!("{}", title.bold().on_cyan());
    eprintln!("{}", "🔐 XChaCha20-Poly1305 | Argon2id | X25519 🔐\n".blue());
}

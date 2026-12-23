mod blob;
mod cli;
mod crypto;
mod envfile;
mod error;
mod fsutil;
mod vault;

use clap::Parser;

fn main() {
    std::process::exit(cli::run(cli::Args::parse()));
}

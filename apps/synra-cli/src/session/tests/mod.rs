use clap::Parser;

use crate::args::Cli;

fn cli(args: &[&str]) -> Cli {
    Cli::try_parse_from(args).expect("parses")
}

mod data;
mod doctor;
mod outcomes;
mod plugins;

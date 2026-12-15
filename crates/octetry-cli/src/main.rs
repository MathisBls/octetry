//! Command line interface of the octetry packet analyzer.
#![forbid(unsafe_code)]

mod read;
mod render;

use clap::{Args, Parser, Subcommand};
use std::{path::PathBuf, process::ExitCode};

const EXIT_CODES: &str = "\
Exit codes:
  0  the whole capture was read, even if some packets are malformed
  1  the file cannot be opened or is not a supported capture, or output failed
  2  invalid command line
  3  the capture is damaged: packets before the damage were printed";

/// Fast, memory-safe packet analysis from your terminal.
#[derive(Parser)]
#[command(name = "octetry", version, after_help = EXIT_CODES)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print one line per packet of a pcap file
    #[command(after_help = EXIT_CODES)]
    Read(ReadArgs),
}

#[derive(Args)]
struct ReadArgs {
    /// Capture to read, or `-` for standard input
    file: PathBuf,
    /// Reject records larger than this many bytes
    #[arg(long, value_name = "BYTES", default_value_t = 256 * 1024)]
    max_packet_size: u32,
}

fn main() -> ExitCode {
    let Command::Read(args) = Cli::parse().command;
    match read::run(&args.file, args.max_packet_size) {
        Ok(()) => ExitCode::SUCCESS,
        // The reader of our output left (`octetry … | head`): nothing went wrong.
        Err(read::Error::Output(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => {
            ExitCode::SUCCESS
        }
        Err(error) => {
            anstream::eprintln!("{}error:{:#} {error}", render::ERROR, render::ERROR);
            ExitCode::from(error.exit_code())
        }
    }
}

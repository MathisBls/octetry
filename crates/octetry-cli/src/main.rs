//! Command line interface of the octetry packet analyzer.
#![forbid(unsafe_code)]

mod error;
mod flows;
mod input;
mod list;
mod live;
mod render;
mod show;

use clap::{Args, Parser, Subcommand, ValueEnum};
use error::Error;
use octetry_explain::Lang;
use std::{path::PathBuf, process::ExitCode};

const EXIT_CODES: &str = "\
Exit codes:
  0  the whole capture was read, even if some packets are malformed
  1  the file cannot be opened or is not a supported capture, or output failed
  2  invalid command line or filter
  3  the capture is damaged: packets before the damage were printed";

const FILTERS: &str = "\
Filters:
  dns                      packets that contain DNS
  192.168.1.10             packets that mention this address
  port 443                 packets from or to this port
  tcp.flags.syn == 1 and not ip.dst == 10.0.0.0/8";

/// Fast, memory-safe packet analysis from your terminal.
#[derive(Parser)]
#[command(name = "octetry", version, after_help = EXIT_CODES)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List the packets of a pcap or pcapng file, one per line
    #[command(after_help = format!("{FILTERS}\n\n{EXIT_CODES}"))]
    Read {
        #[command(flatten)]
        file: FileArgs,
        #[command(flatten)]
        list: ListArgs,
    },
    /// Explain one packet: summary, every field, problems and bytes
    Show {
        #[command(flatten)]
        file: FileArgs,
        /// Number of the packet, as `read` prints it
        number: u64,
        /// Language of the explanations
        #[arg(long, value_enum, default_value_t = Language::En)]
        lang: Language,
        /// Also print the bytes of the packet
        #[arg(long)]
        hex: bool,
    },
    /// List who talked to whom over TCP and UDP
    Conversations {
        #[command(flatten)]
        file: FileArgs,
    },
    /// Print what was said in a conversation, put back in order
    Stream {
        #[command(flatten)]
        file: FileArgs,
        /// Number of the conversation, as `conversations` prints it
        id: u32,
        /// Decrypt TLS with the keys of this file, written by a program run with SSLKEYLOGFILE
        #[arg(long, value_name = "FILE")]
        keys: Option<PathBuf>,
    },
    /// List the network interfaces that can be captured
    Interfaces,
    /// Show packets as they arrive (needs libpcap, or Npcap on Windows)
    #[command(after_help = FILTERS)]
    Capture {
        /// Name of the interface, as `interfaces` prints it
        interface: String,
        /// Filter applied by the system before packets are captured, in pcap syntax
        #[arg(long, value_name = "BPF")]
        capture_filter: Option<String>,
        /// Stop after this many packets
        #[arg(short, long)]
        count: Option<u64>,
        /// Ask the interface for packets meant for other machines too
        #[arg(long)]
        promiscuous: bool,
        #[command(flatten)]
        list: ListArgs,
    },
}

#[derive(Args)]
struct FileArgs {
    /// Capture to read, or `-` for standard input
    file: PathBuf,
    /// Reject records larger than this many bytes
    #[arg(long, value_name = "BYTES", default_value_t = 256 * 1024)]
    max_packet_size: u32,
}

#[derive(Args)]
struct ListArgs {
    /// Keep only the packets that match this filter
    #[arg(short, long, value_name = "FILTER")]
    filter: Option<String>,
    /// Print one JSON object per packet
    #[arg(long)]
    json: bool,
    /// Fields to print, separated by commas, such as `ip.src,tcp.dstport`
    #[arg(long, value_name = "NAMES", value_delimiter = ',')]
    fields: Vec<String>,
    /// Save the packets kept to a new .pcapng or .pcap file instead of printing them
    #[arg(short, long, value_name = "FILE", conflicts_with_all = ["json", "fields"])]
    write: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Language {
    En,
    Fr,
    Es,
    De,
    Ru,
}

fn run(command: Command) -> Result<(), Error> {
    match command {
        Command::Read { file, list } => list::read(&file, &list),
        Command::Show { file, number, lang, hex } => {
            let lang = match lang {
                Language::En => Lang::En,
                Language::Fr => Lang::Fr,
                Language::Es => Lang::Es,
                Language::De => Lang::De,
                Language::Ru => Lang::Ru,
            };
            show::run(&file, number, lang, hex)
        }
        Command::Conversations { file } => flows::conversations(&file),
        Command::Stream { file, id, keys } => flows::stream(&file, id, keys.as_deref()),
        Command::Interfaces => live::interfaces(),
        Command::Capture { interface, capture_filter, count, promiscuous, list } => {
            let options = octetry_capture::Options {
                promiscuous,
                filter: capture_filter,
                ..Default::default()
            };
            live::capture(&interface, &options, count, &list)
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        // The reader of our output left (`octetry … | head`): nothing went wrong.
        Err(Error::Output(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            anstream::eprintln!("{}error:{:#} {error}", render::ERROR, render::ERROR);
            ExitCode::from(error.exit_code())
        }
    }
}

//! Lists the interfaces, or says what to install.

use std::process::ExitCode;

fn main() -> ExitCode {
    let interfaces = match octetry_capture::interfaces() {
        Ok(interfaces) => interfaces,
        Err(error) => {
            eprintln!("{error}.");
            return ExitCode::FAILURE;
        }
    };
    if interfaces.is_empty() {
        println!("No interface found. The right to capture may be missing.");
    }
    for interface in interfaces {
        let flags = interface.flags;
        println!("{}", interface.description.as_deref().unwrap_or(&interface.name));
        println!("  name: {}", interface.name);
        println!("  up: {}, running: {}, loopback: {}", flags.up, flags.running, flags.loopback);
        for address in interface.addresses {
            println!("  address: {address}");
        }
    }
    ExitCode::SUCCESS
}

//! What the command line and the desktop application share: values and times as text, and
//! the link between dissections and reassembly.
#![forbid(unsafe_code)]

mod flows;
mod input;
mod text;

pub use flows::Flows;
pub use input::{Input, datagram_engine, datagram_input, input};
pub use text::{display_value, elapsed};

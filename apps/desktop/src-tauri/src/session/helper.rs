//! Captures with administrator rights on Linux, while the window keeps the rights of the user.
//!
//! The application starts itself again through `pkexec`, which shows the password dialog of the
//! system. That second process opens no window: it writes the capture on its output, says what
//! happens on its error stream, and stops as soon as its input closes, even if the window died.

use super::live::record;
use crate::dto::AppError;
use octetry_capfile::PcapngWriter;
use octetry_capture::Capture;
use std::{
    env,
    ffi::OsString,
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::PathBuf,
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitCode, Stdio},
    thread,
};

/// First argument of the process that captures. The polkit policy names it too.
const RECORD: &str = "--record";
/// Starts our own lines: libraries may write on the same stream.
const PREFIX: &str = "octetry: ";

/// What the capturing process says.
enum Notice {
    Ready,
    Lost(u64),
    Failed(String),
}

impl Notice {
    fn send(&self) {
        let text = match self {
            Self::Ready => "ready".to_owned(),
            Self::Lost(count) => format!("lost {count}"),
            Self::Failed(message) => format!("failed {}", message.replace('\n', " ")),
        };
        // If nobody listens anymore, the input is closed too and the capture is ending.
        let _ = writeln!(io::stderr(), "{PREFIX}{text}");
    }

    fn parse(line: &str) -> Option<Self> {
        let (word, rest) = match line.strip_prefix(PREFIX)?.split_once(' ') {
            Some(parts) => parts,
            None => (line.strip_prefix(PREFIX)?, ""),
        };
        match word {
            "ready" => Some(Self::Ready),
            "lost" => rest.parse().ok().map(Self::Lost),
            "failed" => Some(Self::Failed(rest.to_owned())),
            _ => None,
        }
    }
}

/// Runs the capturing process if the arguments ask for it.
pub fn run_if_asked() -> Option<ExitCode> {
    let mut args = env::args().skip(1);
    if args.next()? != RECORD {
        return None;
    }
    let (interface, filter) = (args.next()?, args.next().unwrap_or_default());
    Some(match run(&interface, &filter) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            Notice::Failed(message).send();
            ExitCode::FAILURE
        }
    })
}

fn run(interface: &str, filter: &str) -> Result<(), String> {
    let mut capture =
        Capture::open(interface, &super::live::options(filter)).map_err(|e| e.to_string())?;
    let stop = capture.stop_handle();
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin(), &mut io::sink());
        stop.stop();
    });
    let mut writer = PcapngWriter::new(BufWriter::new(io::stdout())).map_err(|e| e.to_string())?;
    Notice::Ready.send();
    let mut told = 0;
    record(&mut capture, &mut writer, |lost| {
        if lost != told {
            told = lost;
            Notice::Lost(lost).send();
        }
    })
}

/// A capturing process that has started to capture.
pub(super) struct Helper {
    child: Child,
    output: ChildStdout,
    notices: BufReader<ChildStderr>,
}

/// Asks for the password, and returns once packets are being captured.
pub(super) fn start(interface: &str, filter: &str) -> Result<(Helper, ChildStdin), AppError> {
    let program = program()?;
    let mut command = Command::new("pkexec");
    // Without a password dialog, pkexec would ask in a terminal that nobody looks at.
    command.arg("--disable-internal-agent").arg(&program).args([RECORD, interface, filter]);
    launch(command).map_err(|error| match error {
        Refusal::Dismissed => AppError::new("cancelled", "the password was not given"),
        Refusal::Failed(message) => AppError::new("capture", message),
        Refusal::NoDialog(detail) => AppError::new(
            "capture",
            format!(
                "capturing needs administrator rights, and the system did not grant them \
                 ({detail}). octetry asks for them through polkit: check that pkexec and the \
                 polkit agent of your desktop are installed"
            ),
        ),
    })
}

/// An AppImage is mounted in a folder that the administrator cannot read: the file itself is run.
fn program() -> Result<OsString, AppError> {
    let image = env::var_os("APPIMAGE").filter(|path| PathBuf::from(path).is_file());
    match image {
        Some(path) => Ok(path),
        None => env::current_exe().map(Into::into).map_err(|e| AppError::new("capture", e)),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// The user closed the password dialog.
    Dismissed,
    /// No `pkexec`, no dialog, or a wrong password.
    NoDialog(String),
    Failed(String),
}

fn launch(mut command: Command) -> Result<(Helper, ChildStdin), Refusal> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Refusal::NoDialog(e.to_string()))?;
    let (Some(input), Some(output), Some(errors)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return Err(Refusal::Failed("the capturing process has no streams".into()));
    };
    let mut notices = BufReader::new(errors);
    let mut last = String::new();
    while let Some(line) = next_line(&mut notices) {
        match Notice::parse(&line) {
            Some(Notice::Ready) => return Ok((Helper { child, output, notices }, input)),
            Some(Notice::Failed(message)) => {
                let _ = child.wait();
                return Err(Refusal::Failed(message));
            }
            Some(Notice::Lost(_)) => {}
            None if line.trim().is_empty() => {}
            None => last = line,
        }
    }
    // pkexec(1): 126 when the dialog was dismissed, 127 when the rights were not obtained.
    match child.wait().ok().and_then(|status| status.code()) {
        Some(126) => Err(Refusal::Dismissed),
        Some(127) => Err(Refusal::NoDialog(last)),
        _ => Err(Refusal::Failed(format!("the capturing process ended early: {last}"))),
    }
}

/// Reads one line, of a bounded length.
fn next_line(from: &mut BufReader<ChildStderr>) -> Option<String> {
    let mut line = Vec::new();
    let read = from.by_ref().take(4096).read_until(b'\n', &mut line).ok()?;
    (read > 0).then(|| String::from_utf8_lossy(&line).trim_end().to_owned())
}

impl Helper {
    /// Copies the capture to `file` until the process ends.
    pub(super) fn copy(
        mut self,
        file: &mut impl Write,
        lost: impl Fn(u64) + Send,
    ) -> Result<(), String> {
        let mut notices = self.notices;
        let (copied, failure) = thread::scope(|scope| {
            let listener = scope.spawn(move || {
                let mut failure = None;
                while let Some(line) = next_line(&mut notices) {
                    match Notice::parse(&line) {
                        Some(Notice::Lost(count)) => lost(count),
                        Some(Notice::Failed(message)) => failure = Some(message),
                        Some(Notice::Ready) | None => {}
                    }
                }
                failure
            });
            let copied = io::copy(&mut self.output, file);
            // A full disk: the process must see that nobody reads it anymore.
            drop(self.output);
            (copied, listener.join().ok().flatten())
        });
        let status = self.child.wait().map_err(|e| e.to_string())?;
        copied.map_err(|e| e.to_string())?;
        match failure {
            Some(message) => Err(message),
            None if status.success() => Ok(()),
            None => Err("the capture stopped unexpectedly".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notices_survive_the_trip() {
        assert!(matches!(Notice::parse("octetry: ready"), Some(Notice::Ready)));
        assert!(matches!(Notice::parse("octetry: lost 12"), Some(Notice::Lost(12))));
        let failed = Notice::parse("octetry: failed no such device");
        assert!(matches!(failed, Some(Notice::Failed(text)) if text == "no such device"));
        for other in ["", "ready", "octetry: lost many", "Gtk-WARNING: ready", "octetry: "] {
            assert!(Notice::parse(other).is_none(), "{other}");
        }
    }

    #[cfg(unix)]
    mod with_a_shell {
        use super::*;
        use std::sync::atomic::{AtomicU64, Ordering};

        fn shell(script: &str) -> Command {
            let mut command = Command::new("sh");
            command.args(["-c", script]);
            command
        }

        #[test]
        fn a_capture_is_copied_until_the_input_closes() {
            let script = "echo noise >&2; echo 'octetry: ready' >&2; printf abc; \
                          echo 'octetry: lost 7' >&2; cat > /dev/null; printf def";
            let (helper, input) = launch(shell(script)).ok().expect("ready");
            let lost = AtomicU64::new(0);
            drop(input);
            let mut copy = Vec::new();
            let result = helper.copy(&mut copy, |count| lost.store(count, Ordering::Relaxed));
            assert_eq!((result, copy.as_slice()), (Ok(()), &b"abcdef"[..]));
            assert_eq!(lost.into_inner(), 7);
        }

        #[test]
        fn refusals_are_told_apart() {
            let refusal = |script: &str| launch(shell(script)).err();
            assert_eq!(refusal("exit 126"), Some(Refusal::Dismissed));
            assert_eq!(
                refusal("echo 'Not authorized' >&2; exit 127"),
                Some(Refusal::NoDialog("Not authorized".into()))
            );
            assert_eq!(
                refusal("echo 'octetry: failed no such device' >&2; exit 1"),
                Some(Refusal::Failed("no such device".into()))
            );
            let missing = launch(Command::new("/nonexistent/pkexec")).err();
            assert!(matches!(missing, Some(Refusal::NoDialog(_))));
        }

        #[test]
        fn a_sudden_end_is_reported() {
            let (helper, _input) =
                launch(shell("echo 'octetry: ready' >&2; exit 3")).ok().expect("ready");
            assert!(helper.copy(&mut Vec::new(), |_| {}).is_err());
        }
    }
}

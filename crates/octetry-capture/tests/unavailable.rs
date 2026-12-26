//! The real library lookup, on whatever machine runs the tests.

use octetry_capture::{Capture, CaptureError, Options, check_available, interfaces};

#[test]
fn a_missing_library_is_a_clear_error_everywhere() {
    let Err(error) = check_available() else {
        eprintln!("skipped: a capture library is installed");
        return;
    };
    let CaptureError::Unavailable(unavailable) = &error else { panic!("{error:?}") };
    assert!(!unavailable.problem().is_empty());
    assert_eq!(interfaces().unwrap_err(), error);
    assert_eq!(Capture::open("any", &Options::default()).unwrap_err(), error);
    if cfg!(windows) {
        let text = error.to_string();
        assert!(text.contains(r"\Npcap\wpcap.dll"), "{text}");
        assert!(text.contains("https://npcap.com"), "{text}");
    }
}

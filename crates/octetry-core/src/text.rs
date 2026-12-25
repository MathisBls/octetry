/// True for a character that must not reach a screen as it is when it comes from a packet.
///
/// These are control characters, which can act on a terminal, and characters that are
/// invisible or change the order of the text around them: they can make a text look like
/// another one.
pub fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

#[cfg(test)]
mod tests {
    use super::is_unsafe_char;

    #[test]
    fn only_harmful_characters_are_unsafe() {
        for c in "\0\n\r\t\u{1b}\u{7f}\u{85}\u{9f}\u{200f}\u{202e}\u{2066}\u{feff}\u{e0041}".chars()
        {
            assert!(is_unsafe_char(c), "{c:?}");
        }
        for c in "a ~\"\\é\u{a0}→…日ع😀\u{fffd}".chars() {
            assert!(!is_unsafe_char(c), "{c:?}");
        }
    }
}

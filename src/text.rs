//! Making text from peers and requests safe to show on a terminal or popup.

/// Escapes characters that could rewrite or disguise the prompt on a
/// terminal: control characters (including ANSI escape sequences) and
/// invisible or bidirectional-override formatting characters.
pub fn sanitize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        // Zero-width and bidirectional formatting, line and paragraph
        // separators (a line break in a popup), invisible operators and
        // tag characters.
        let disguising = matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        );
        if c.is_control() || disguising {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Text from a request's data (or a key comment), made safe to print and
/// cut short at `max` characters.
pub fn shown(raw: &[u8], max: usize) -> String {
    let text = String::from_utf8_lossy(raw);
    if text.chars().count() > max {
        let truncated: String = text.chars().take(max).collect();
        format!("{}…", sanitize(&truncated))
    } else {
        sanitize(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_escapes_terminal_tricks() {
        let cases = [
            ("sudo apt upgrade", "sudo apt upgrade"),
            ("päivitä", "päivitä"),
            ("a\x1b[2Kb", "a\\u{1b}[2Kb"),
            ("x\ny", "x\\u{a}y"),
            ("evil\u{202E}txt", "evil\\u{202e}txt"),
            // Line breaks in a popup, invisible operators and tags.
            ("a\u{2028}b\u{2029}c", "a\\u{2028}b\\u{2029}c"),
            ("a\u{061C}b\u{2060}c", "a\\u{61c}b\\u{2060}c"),
            ("a\u{E0041}b", "a\\u{e0041}b"),
        ];
        for (raw, expected) in cases {
            assert_eq!(sanitize(raw), expected);
        }
    }
}

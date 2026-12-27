//! Parse Windows Security event 4663 ("an attempt was made to access an
//! object"), rendered as XML: which process read which audited file.
//!
//! File and process names are chosen by untrusted programs. Windows escapes
//! markup inside them, so the XML is split into fields first and each value is
//! decoded once afterwards: a name can never pose as another field. Every
//! step is a single linear pass.

/// One "a process read a file's data" event.
pub struct ReadEvent {
    pub pid: u32,
    pub exe: String,
    pub file: String,
}

/// `FILE_READ_DATA` in an event's `AccessMask`.
const READ_DATA: u32 = 0x1;

/// Read a 4663 event. `None` for any other event, an access that did not ask
/// for the file's data, or a missing or unusable field.
pub fn parse_4663(xml: &str) -> Option<ReadEvent> {
    let (_, id) = xml.split_once("<EventID>")?;
    if !id.starts_with("4663</EventID>") {
        return None;
    }

    let (mut file, mut mask, mut pid, mut exe) = (None, None, None, None);
    for (name, value) in xml.split("<Data ").skip(1).filter_map(data_field) {
        let slot = match name {
            "ObjectName" => &mut file,
            "AccessMask" => &mut mask,
            "ProcessId" => &mut pid,
            "ProcessName" => &mut exe,
            _ => continue,
        };
        slot.get_or_insert(value);
    }

    if number(mask?)? & READ_DATA == 0 {
        return None;
    }
    let pid = number(pid?).filter(|&p| p != 0)?;
    Some(ReadEvent {
        pid,
        exe: decode(exe?),
        file: decode(file?),
    })
}

/// Name and still-escaped value of one element, given the text after `<Data `.
/// `None` when it is malformed or has no value.
fn data_field(element: &str) -> Option<(&str, &str)> {
    let attr = element.trim_start().strip_prefix("Name=")?;
    let quote = attr.chars().next().filter(|&c| c == '\'' || c == '"')?;
    let (name, rest) = attr[1..].split_once(quote)?;
    let (value, _) = rest.strip_prefix('>')?.split_once("</Data>")?;
    (!value.is_empty()).then_some((name, value))
}

/// A decimal or `0x` hexadecimal number.
fn number(text: &str) -> Option<u32> {
    match text.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Replace the five XML entities, left to right, each `&` looked at once.
fn decode(text: &str) -> String {
    const ENTITIES: [(&str, char); 5] = [
        ("amp;", '&'),
        ("lt;", '<'),
        ("gt;", '>'),
        ("quot;", '"'),
        ("apos;", '\''),
    ];
    let mut parts = text.split('&');
    let mut out = String::with_capacity(text.len());
    out.push_str(parts.next().unwrap_or_default());
    for part in parts {
        match ENTITIES.iter().find(|(e, _)| part.starts_with(e)) {
            Some((entity, c)) => {
                out.push(*c);
                out.push_str(&part[entity.len()..]);
            }
            None => {
                out.push('&');
                out.push_str(part);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4663</EventID></System><EventData><Data Name='ObjectType'>File</Data><Data Name='ObjectName'>C:\Users\A &amp; B\AppData\Local\Google\Chrome\User Data\Default\Login Data</Data><Data Name='AccessMask'>0x1</Data><Data Name='ProcessId'>0x1a2c</Data><Data Name='ProcessName'>C:\Users\u\Downloads\CoolGame.exe</Data></EventData></Event>"#;

    #[test]
    fn parses_a_read() {
        let e = parse_4663(XML).unwrap();
        assert_eq!(e.pid, 0x1a2c);
        assert_eq!(e.exe, r"C:\Users\u\Downloads\CoolGame.exe");
        assert!(e.file.starts_with(r"C:\Users\A & B\"));
        assert!(parse_4663(&XML.replace("4663", "4656")).is_none());
        assert!(parse_4663(&XML.replace("'AccessMask'>0x1<", "'AccessMask'>0x80<")).is_none());
        assert!(parse_4663("<Event").is_none());
    }

    #[test]
    fn a_hostile_name_cannot_forge_a_field() {
        let xml = XML.replace(
            "Login Data",
            "x&lt;/Data&gt;&lt;Data Name='ProcessId'&gt;4&lt;/Data&gt; &amp;lt; &quot;&apos;",
        );
        let e = parse_4663(&xml).unwrap();
        assert_eq!(e.pid, 0x1a2c);
        // Decoded exactly once: `&amp;lt;` stays the text `&lt;`.
        assert!(e
            .file
            .ends_with(r#"x</Data><Data Name='ProcessId'>4</Data> &lt; "'"#));
    }

    #[test]
    fn accepts_double_quotes_and_a_decimal_pid() {
        let xml = XML.replace('\'', "\"").replace("0x1a2c", "6700");
        assert_eq!(parse_4663(&xml).unwrap().pid, 6700);
    }

    #[test]
    fn rejects_a_zero_or_missing_field() {
        for pid in ["0", "0x0", "", "nope", "0x100000000"] {
            assert!(parse_4663(&XML.replace("0x1a2c", pid)).is_none(), "{pid}");
        }
        for name in ["ObjectName", "AccessMask", "ProcessId", "ProcessName"] {
            let xml = XML.replace(&format!("'{name}'"), "'Other'");
            assert!(parse_4663(&xml).is_none(), "{name}");
        }
        let empty = XML.replace(r">C:\Users\u\Downloads\CoolGame.exe</Data>", "/>");
        assert!(parse_4663(&empty).is_none());
    }

    #[test]
    fn survives_truncated_and_unusual_input() {
        for (end, _) in XML.char_indices() {
            let _ = parse_4663(&XML[..end]);
        }
        let xml = XML.replace("Login Data", "&& &bogus; ş&");
        assert!(parse_4663(&xml).unwrap().file.ends_with("&& &bogus; ş&"));
    }
}

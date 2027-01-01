//! Strict, bounded parser for WebDAV `207 Multi-Status` bodies (`PROPFIND` results).
//!
//! * Namespace-aware: only `DAV:` elements count, whatever prefix the server uses.
//! * Only properties from a `propstat` with a 2xx status are accepted.
//! * DTDs are rejected outright (no entity expansion, no external entities); only the five
//!   predefined entities and numeric character references are resolved.
//! * Nesting depth, text length and number of responses are bounded.

use quick_xml::NsReader;
use quick_xml::events::{BytesRef, Event};
use quick_xml::name::{Namespace, ResolveResult};

use crate::error::{Error, Result};

const MAX_DEPTH: usize = 16;
const MAX_TEXT: usize = 4096;

/// One `<response>` of a multistatus body.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub href: String,
    pub is_collection: bool,
    pub etag: Option<String>,
    pub size: Option<u64>,
}

#[derive(Default)]
struct Propstat {
    status_ok: Option<bool>,
    is_collection: bool,
    etag: Option<String>,
    size: Option<u64>,
}

fn bad(msg: &str) -> Error {
    Error::Protocol(format!("malformed multistatus: {msg}"))
}

/// Parses a multistatus document into at most `max_entries` entries.
pub(crate) fn parse_multistatus(body: &[u8], max_entries: usize) -> Result<Vec<Entry>> {
    let mut reader = NsReader::from_reader(body);
    reader.config_mut().expand_empty_elements = true;

    let mut buf = Vec::new();
    // Local names of the open elements; non-DAV elements are recorded as "" so they match nothing.
    let mut stack: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut entries: Vec<Entry> = Vec::new();
    let mut entry = Entry::default();
    let mut propstat = Propstat::default();
    let mut saw_root = false;

    loop {
        buf.clear();
        let (ns, event) = reader
            .read_resolved_event_into(&mut buf)
            .map_err(|e| bad(&e.to_string()))?;
        match event {
            Event::Start(start) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(bad("nesting too deep"));
                }
                let is_dav = matches!(ns, ResolveResult::Bound(Namespace("DAV:")));
                let name = if is_dav {
                    start.local_name().into_inner().to_owned()
                } else {
                    String::new()
                };
                if stack.is_empty() {
                    if name != "multistatus" {
                        return Err(bad("root element is not DAV:multistatus"));
                    }
                    saw_root = true;
                }
                stack.push(name);
                text.clear();
                match path(&stack).as_slice() {
                    ["multistatus", "response"] => entry = Entry::default(),
                    ["multistatus", "response", "propstat"] => propstat = Propstat::default(),
                    [
                        "multistatus",
                        "response",
                        "propstat",
                        "prop",
                        "resourcetype",
                        "collection",
                    ] => {
                        propstat.is_collection = true;
                    }
                    _ => {}
                }
            }
            Event::Text(t) => push_text(&mut text, &t.xml10_content())?,
            Event::CData(c) => push_text(&mut text, &c.xml10_content())?,
            Event::GeneralRef(r) => push_text(&mut text, &resolve_ref(&r)?)?,
            Event::End(_) => {
                match path(&stack).as_slice() {
                    ["multistatus", "response", "href"] => entry.href = text.trim().to_owned(),
                    ["multistatus", "response", "propstat", "status"] => {
                        propstat.status_ok = Some(status_is_success(text.trim())?);
                    }
                    ["multistatus", "response", "propstat", "prop", "getetag"] => {
                        propstat.etag = Some(text.trim().to_owned());
                    }
                    [
                        "multistatus",
                        "response",
                        "propstat",
                        "prop",
                        "getcontentlength",
                    ] => {
                        // Empty elements are normal inside 404 propstats (and for collections).
                        if !text.trim().is_empty() {
                            propstat.size = Some(
                                text.trim()
                                    .parse()
                                    .map_err(|_| bad("invalid getcontentlength"))?,
                            );
                        }
                    }
                    ["multistatus", "response", "propstat"] => match propstat.status_ok {
                        Some(true) => {
                            entry.is_collection |= propstat.is_collection;
                            if propstat.etag.is_some() {
                                entry.etag = propstat.etag.take();
                            }
                            if propstat.size.is_some() {
                                entry.size = propstat.size;
                            }
                        }
                        Some(false) => {}
                        None => return Err(bad("propstat without status")),
                    },
                    ["multistatus", "response"] => {
                        if entry.href.is_empty() {
                            return Err(bad("response without href"));
                        }
                        if entries.len() >= max_entries {
                            return Err(Error::TooManyEntries { limit: max_entries });
                        }
                        entries.push(std::mem::take(&mut entry));
                    }
                    _ => {}
                }
                stack.pop();
                text.clear();
            }
            Event::DocType(_) => return Err(bad("DTDs are not allowed")),
            Event::Eof => break,
            Event::Empty(_) | Event::Comment(_) | Event::Decl(_) | Event::PI(_) => {}
        }
    }
    if !saw_root || !stack.is_empty() {
        return Err(bad("incomplete document"));
    }
    Ok(entries)
}

fn path(stack: &[String]) -> Vec<&str> {
    stack.iter().map(String::as_str).collect::<Vec<_>>()
}

fn push_text(text: &mut String, piece: &str) -> Result<()> {
    if text.len() + piece.len() > MAX_TEXT {
        return Err(bad("text node too long"));
    }
    text.push_str(piece);
    Ok(())
}

fn resolve_ref(r: &BytesRef<'_>) -> Result<String> {
    if r.is_char_ref() {
        return match r.resolve_char_ref() {
            Ok(Some(c)) => Ok(c.to_string()),
            _ => Err(bad("invalid character reference")),
        };
    }
    match &*r.xml10_content() {
        "lt" => Ok("<".to_owned()),
        "gt" => Ok(">".to_owned()),
        "amp" => Ok("&".to_owned()),
        "apos" => Ok("'".to_owned()),
        "quot" => Ok("\"".to_owned()),
        _ => Err(bad("unknown entity reference")),
    }
}

/// `HTTP/1.1 200 OK` -> true; `HTTP/1.1 404 Not Found` -> false.
fn status_is_success(status: &str) -> Result<bool> {
    let code = status
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok());
    match code {
        Some(c) if (200..300).contains(&c) => Ok(true),
        Some(c) if (100..600).contains(&c) => Ok(false),
        _ => Err(bad("unparseable propstat status")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEXTCLOUD_LIKE: &str = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns" xmlns:oc="http://owncloud.org/ns">
 <d:response>
  <d:href>/remote.php/dav/files/svc/AppStorage/DayPlan/</d:href>
  <d:propstat><d:prop><d:getetag>&quot;dir1&quot;</d:getetag><d:resourcetype><d:collection/></d:resourcetype></d:prop>
   <d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  <d:propstat><d:prop><d:getcontentlength/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>
 </d:response>
 <d:response>
  <d:href>/remote.php/dav/files/svc/AppStorage/DayPlan/caf%C3%A9.json</d:href>
  <d:propstat><d:prop><d:getetag>"abc123"</d:getetag><d:getcontentlength>42</d:getcontentlength><d:resourcetype/></d:prop>
   <d:status>HTTP/1.1 200 OK</d:status></d:propstat>
 </d:response>
</d:multistatus>"#;

    #[test]
    fn parses_collection_and_file_entries() {
        let entries = parse_multistatus(NEXTCLOUD_LIKE.as_bytes(), 10).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_collection);
        assert_eq!(
            entries[0].etag.as_deref(),
            Some("\"dir1\""),
            "entities resolved"
        );
        assert_eq!(entries[0].size, None, "404 propstat ignored");
        assert!(!entries[1].is_collection);
        assert_eq!(entries[1].etag.as_deref(), Some("\"abc123\""));
        assert_eq!(entries[1].size, Some(42));
        assert!(
            entries[1].href.ends_with("caf%C3%A9.json"),
            "href stays percent-encoded"
        );
    }

    #[test]
    fn accepts_any_prefix_and_default_namespace() {
        let xml = r#"<multistatus xmlns="DAV:"><response><href>/a</href><propstat><prop>
            <getcontentlength>7</getcontentlength></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>"#;
        assert_eq!(
            parse_multistatus(xml.as_bytes(), 5).unwrap()[0].size,
            Some(7)
        );
        let xml = xml
            .replace("xmlns=\"DAV:\"", "xmlns:X=\"DAV:\"")
            .replace('<', "<X:")
            .replace("<X:/", "</X:");
        assert_eq!(
            parse_multistatus(xml.as_bytes(), 5).unwrap()[0].size,
            Some(7)
        );
    }

    #[test]
    fn ignores_properties_in_other_namespaces() {
        let xml = r#"<d:multistatus xmlns:d="DAV:" xmlns:o="urn:other"><d:response><d:href>/a</d:href><d:propstat><d:prop>
            <o:getcontentlength>999</o:getcontentlength><d:getcontentlength>5</d:getcontentlength></d:prop>
            <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#;
        assert_eq!(
            parse_multistatus(xml.as_bytes(), 5).unwrap()[0].size,
            Some(5)
        );
    }

    #[test]
    fn rejects_malformed_documents() {
        let wrap =
            |inner: &str| format!(r#"<d:multistatus xmlns:d="DAV:">{inner}</d:multistatus>"#);
        let cases = [
            "".to_owned(),
            "not xml".to_owned(),
            r#"<d:multistatus xmlns:d="DAV:"><d:response>"#.to_owned(), // truncated
            r#"<other xmlns="DAV:"/>"#.to_owned(),                      // wrong root
            r#"<multistatus/>"#.to_owned(),                             // wrong namespace
            wrap(
                "<d:response><d:propstat><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
            ), // no href
            wrap("<d:response><d:href>/a</d:href><d:propstat><d:prop/></d:propstat></d:response>"), // no status
            wrap(
                "<d:response><d:href>/a</d:href><d:propstat><d:prop><d:getcontentlength>x</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
            ),
            wrap(
                "<d:response><d:href>/a</d:href><d:propstat><d:status>nonsense</d:status></d:propstat></d:response>",
            ),
            wrap("<d:response><d:href>/a&bogus;</d:href></d:response>"), // unknown entity
        ];
        for xml in cases {
            assert!(
                matches!(
                    parse_multistatus(xml.as_bytes(), 5),
                    Err(Error::Protocol(_))
                ),
                "{xml}"
            );
        }
    }

    #[test]
    fn rejects_dtds_and_entity_expansion() {
        let xml = r#"<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x "boom">]><d:multistatus xmlns:d="DAV:"><d:response><d:href>/&x;</d:href></d:response></d:multistatus>"#;
        assert!(matches!(
            parse_multistatus(xml.as_bytes(), 5),
            Err(Error::Protocol(_))
        ));
    }

    #[test]
    fn enforces_bounds() {
        let many: String = (0..5)
            .map(|i| format!("<d:response><d:href>/{i}</d:href></d:response>"))
            .collect();
        let xml = format!(r#"<d:multistatus xmlns:d="DAV:">{many}</d:multistatus>"#);
        assert!(parse_multistatus(xml.as_bytes(), 5).is_ok());
        assert!(matches!(
            parse_multistatus(xml.as_bytes(), 4),
            Err(Error::TooManyEntries { limit: 4 })
        ));

        let deep = format!("{}{}", "<a>".repeat(40), "</a>".repeat(40));
        let xml = format!(r#"<d:multistatus xmlns:d="DAV:">{deep}</d:multistatus>"#);
        assert!(matches!(
            parse_multistatus(xml.as_bytes(), 5),
            Err(Error::Protocol(_))
        ));

        let long = "x".repeat(5000);
        let xml = format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{long}</d:href></d:response></d:multistatus>"#
        );
        assert!(matches!(
            parse_multistatus(xml.as_bytes(), 5),
            Err(Error::Protocol(_))
        ));
    }
}

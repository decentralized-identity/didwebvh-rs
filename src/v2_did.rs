//! The did:webvh v2.0 (draft) DID syntax: ASCII domain names, IP address
//! hosts and percent-encoded path segments.
//!
//! These rules apply to the `state.id` of an entry processed under v2.0
//! ([`crate::url::check_state_id`]). IP address hosts are also read from the
//! DID being resolved ([`crate::url::WebVHURL::parse_did_url`]), in builds
//! with `experimental-v2_0`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::DIDWebVHError;

fn invalid(what: impl std::fmt::Display) -> DIDWebVHError {
    DIDWebVHError::InvalidMethodIdentifier(format!("Invalid DID: {what}"))
}

/// Case-insensitive `strip_prefix` for ASCII.
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())
        .filter(|p| p.eq_ignore_ascii_case(prefix))
        .and_then(|_| s.get(prefix.len()..))
}

/// Position of the first `%3A` or `%3a`.
fn find_encoded_colon(s: &str) -> Option<usize> {
    s.find("%3A").into_iter().chain(s.find("%3a")).min()
}

/// Is this host (without a port) to be read as an IP address? "One whose
/// final label consists only of digits" is an IPv4 address, one that begins
/// with `%5B` an IPv6 address.
fn is_ip_form(host: &str) -> bool {
    strip_prefix_ci(host, "%5B").is_some()
        || host
            .rsplit('.')
            .next()
            .is_some_and(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
}

/// Splits a DID's domain component into its host and the text of its port.
/// The colons inside an IPv6 address do not start a port.
fn split_port(component: &str) -> Result<(&str, Option<&str>), DIDWebVHError> {
    let host_end = if strip_prefix_ci(component, "%5B").is_some() {
        let end = component
            .find("%5D")
            .into_iter()
            .chain(component.find("%5d"))
            .min()
            .ok_or_else(|| invalid("an IPv6 address must end with %5D"))?;
        end + 3
    } else {
        find_encoded_colon(component).unwrap_or(component.len())
    };
    let (host, rest) = component.split_at(host_end);
    if rest.is_empty() {
        return Ok((host, None));
    }
    strip_prefix_ci(rest, "%3A")
        .map(|port| (host, Some(port)))
        .ok_or_else(|| invalid("only a port (%3A<port>) may follow the host"))
}

fn parse_port(port: &str) -> Result<u16, DIDWebVHError> {
    if (1..=5).contains(&port.len())
        && port.bytes().all(|b| b.is_ascii_digit())
        && let Ok(port @ 1..) = port.parse::<u16>()
    {
        Ok(port)
    } else {
        Err(invalid(format!("port ({port}) must be 1 to 65535")))
    }
}

/// Reads a host in IP address form. Each address has exactly one valid form.
fn parse_ip(host: &str) -> Result<IpAddr, DIDWebVHError> {
    let Some(rest) = strip_prefix_ci(host, "%5B") else {
        // `Ipv4Addr` parses four dotted decimals and refuses leading zeros,
        // shorter forms and other bases.
        return host
            .parse::<Ipv4Addr>()
            .map(IpAddr::V4)
            .map_err(|_| invalid(format!("{host} is not an IPv4 address in dotted decimal")));
    };
    let text = rest.get(..rest.len().saturating_sub(3)).unwrap_or_default();
    let text = text.replace("%3A", ":").replace("%3a", ":");
    // Refuses zone identifiers, dotted IPv4 and any other encoded character;
    // comparing with the RFC 5952 text refuses every other spelling.
    match text.parse::<Ipv6Addr>() {
        Ok(ip) if rfc5952(ip) == text => Ok(IpAddr::V6(ip)),
        _ => Err(invalid(format!(
            "{host} is not an IPv6 address in RFC 5952 form, such as %5B2001%3Adb8%3A%3A1%5D"
        ))),
    }
}

/// The RFC 5952 §4 text of `ip`, always in hexadecimal: did:webvh does not
/// allow the dotted form `Ipv6Addr` displays for an IPv4-mapped address.
pub(crate) fn rfc5952(ip: Ipv6Addr) -> String {
    let segments = ip.segments();
    // The longest run of two or more zero fields, the first one on a tie.
    let (mut best_start, mut best_len) = (0, 1);
    let mut start = 0;
    while start < segments.len() {
        let len = segments[start..].iter().take_while(|s| **s == 0).count();
        if len > best_len {
            (best_start, best_len) = (start, len);
        }
        start += len + 1;
    }
    let hex = |part: &[u16]| {
        part.iter()
            .map(|s| format!("{s:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    if best_len < 2 {
        return hex(&segments);
    }
    format!(
        "{}::{}",
        hex(&segments[..best_start]),
        hex(&segments[best_start + best_len..])
    )
}

/// If the domain component of a DID holds an IP address, that address and the
/// port. `None` for a domain name.
pub(crate) fn parse_ip_component(
    component: &str,
) -> Result<Option<(IpAddr, Option<u16>)>, DIDWebVHError> {
    let encoded_ipv6 = strip_prefix_ci(component, "%5B").is_some();
    let host = find_encoded_colon(component)
        .filter(|_| !encoded_ipv6)
        .and_then(|end| component.get(..end))
        .unwrap_or(component);
    if !is_ip_form(host) {
        return Ok(None);
    }
    let (host, port) = split_port(component)?;
    Ok(Some((parse_ip(host)?, port.map(parse_port).transpose()?)))
}

/// Does the DID `did` have an IP address, valid or not, in place of a domain
/// name?
pub(crate) fn has_ip_host(did: &str) -> bool {
    did.strip_prefix("did:webvh:")
        .and_then(|rest| rest.split(':').nth(1))
        .is_some_and(|component| !matches!(parse_ip_component(component), Ok(None)))
}

/// Checks that `did` is a bare did:webvh DID in the v2.0 syntax.
pub(crate) fn check_did(did: &str) -> Result<(), DIDWebVHError> {
    let rest = did
        .strip_prefix("did:webvh:")
        .ok_or_else(|| invalid(format!("{did} is not a did:webvh DID")))?;
    let mut components = rest.split(':');

    let scid = components.next().unwrap_or_default();
    if scid.is_empty() || !scid.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(invalid(format!("{scid:?} is not a SCID")));
    }

    let component = components
        .next()
        .ok_or_else(|| invalid(format!("{did} has no domain")))?;
    if parse_ip_component(component)?.is_none() {
        let (host, port) = split_port(component)?;
        check_domain_name(host)?;
        port.map(parse_port).transpose()?;
    }

    components.try_for_each(check_path_segment)
}

/// An ASCII fully qualified domain name: "LDH labels", at least two, the last
/// of them not one a URL parser would read as part of an IPv4 address.
fn check_domain_name(host: &str) -> Result<(), DIDWebVHError> {
    let refuse = |why: &str| Err(invalid(format!("domain name ({host}) {why}")));
    if host.len() > 253 {
        return refuse("is longer than 253 characters");
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        let ldh = label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !ldh
            || !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return refuse(
                "must have labels of 1 to 63 ASCII letters, digits and inner hyphens; write an \
                 international name with its xn-- labels",
            );
        }
        if strip_prefix_ci(label, "xn--").is_some() && label.bytes().any(|b| b.is_ascii_uppercase())
        {
            return refuse("must have its xn-- labels in lowercase");
        }
    }
    let [_, .., last] = labels.as_slice() else {
        return refuse("must have at least two labels");
    };
    let hex_number = strip_prefix_ci(last, "0x")
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    if hex_number || last.bytes().all(|b| b.is_ascii_digit()) {
        return refuse("ends in a number, which URL parsers read as an IP address");
    }
    Ok(())
}

/// One path segment: DID `idchar`s that, percent-decoded once, are safe to
/// put in the path of a URL.
fn check_path_segment(segment: &str) -> Result<(), DIDWebVHError> {
    let refuse = |why: &str| Err(invalid(format!("path segment ({segment:?}) {why}")));
    let bytes = segment.as_bytes();
    let mut i = 0;
    while let Some(b) = bytes.get(i) {
        let encoded = *b == b'%'
            && bytes
                .get(i + 1..i + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit));
        if encoded {
            i += 3;
        } else if b.is_ascii_alphanumeric() || b".-_".contains(b) {
            i += 1;
        } else {
            return refuse("has a character that must be percent-encoded, or a bad % sequence");
        }
    }
    let Ok(decoded) = percent_encoding::percent_decode_str(segment).decode_utf8() else {
        return refuse("does not decode to UTF-8");
    };
    if decoded.is_empty()
        || decoded == "."
        || decoded == ".."
        || decoded.contains(['/', '\\', '\0'])
        || decoded.trim() != decoded
    {
        return refuse("is not allowed");
    }
    Ok(())
}

/// `text` with the hexadecimal digits of each percent-encoded octet in
/// uppercase: the one normalization v2.0 allows when comparing DIDs.
pub(crate) fn uppercase_percent_encoding(text: &str) -> String {
    let mut pending = 0;
    text.chars()
        .map(|c| {
            if c == '%' {
                pending = 2;
                c
            } else if pending > 0 {
                pending -= 1;
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCID: &str = "QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE";

    fn did(rest: &str) -> String {
        format!("did:webvh:{SCID}:{rest}")
    }

    #[test]
    fn accepts_the_v2_forms() {
        for ok in [
            "example.com",
            "example.com%3A3000",
            "example.com%3a65535:dids:issuer",
            "Example.COM",
            "xn--jp-cd2fp15c.example",
            "a-b.c0m",
            "example.0xyz",
            "example.com:caf%C3%A9:a%20b",
            "203.0.113.10",
            "203.0.113.10%3A8443:dids",
            "%5B2001%3Adb8%3A%3A1%5D",
            "%5b2001%3adb8%3a%3a1%5d%3a3000:dids:issuer",
            "%5B%3A%3Affff%3Acb00%3A710a%5D",
        ] {
            check_did(&did(ok)).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
    }

    #[test]
    fn refuses_everything_else() {
        let long_label = format!("{}.com", "a".repeat(64));
        let long_name = format!("{}com", "abcdefgh.".repeat(30));
        for bad in [
            "",
            "localhost",
            "例え.jp",
            "%E4%BE%8B.jp",
            "exa%6Dple.com",
            "example.com.",
            ".example.com",
            "-a.com",
            "a-.com",
            "a_b.com",
            "XN--jp-cd2fp15c.example",
            "xn--JP-cd2fp15c.example",
            long_label.as_str(),
            long_name.as_str(),
            "example.com%3A",
            "example.com%3A0",
            "example.com%3A65536",
            "example.com%3A+80",
            "example.com%3A80%3A81",
            "example.com%3A000080",
            // Ends in a number: only a strict IPv4 address may.
            "example.123",
            "example.0x7f",
            "example.0x",
            "203.0.2570",
            "0xcb.0.113.10",
            "203.0.113.010",
            "3405803786",
            "203.0.113.10.",
            // Not the RFC 5952 text.
            "%5B2001%3ADB8%3A%3A1%5D",
            "%5B2001%3A0db8%3A%3A1%5D",
            "%5B2001%3Adb8%3A0%3A0%3A0%3A0%3A0%3A1%5D",
            "%5B%3A%3Affff%3A203.0.113.10%5D",
            "%5Bfe80%3A%3A1%25eth0%5D",
            "%5B2001%3Adb8%3A%3A1",
            "%5B2001%3Adb8%3A%3A1%5Dx",
            "%5B%5D",
            "[2001",
            "example.com:",
            "example.com:..",
            "example.com:%2E%2e",
            "example.com:a%2Fb",
            "example.com:a%5Cb",
            "example.com:a%00",
            "example.com:%20a",
            "example.com:a%E3%80%80",
            "example.com:%FF",
            "example.com:%zz",
            "example.com:a%2",
            "example.com:é",
            "example.com/path",
            "example.com?versionId=1",
            "example.com:a#key",
        ] {
            assert!(check_did(&did(bad)).is_err(), "{bad} must be refused");
        }
        assert!(check_did("did:web:example.com").is_err());
        assert!(check_did("did:webvh:{SCID}:example.com").is_err());
    }

    #[test]
    fn rfc5952_text() {
        for text in [
            "::",
            "::1",
            "1::",
            "2001:db8::1",
            "2001:db8:0:1:1:1:1:1",
            "2001:0:0:1::1",
            "2001:db8::1:0:0:1",
            "::ffff:c000:201",
            "1:2:3:4:5:6:7:8",
        ] {
            assert_eq!(rfc5952(text.parse().unwrap()), text);
        }
    }

    #[test]
    fn percent_encoding_case() {
        assert_eq!(uppercase_percent_encoding("a%3ab%c3%a9f"), "a%3Ab%C3%A9f");
        assert_eq!(uppercase_percent_encoding("%"), "%");
    }
}

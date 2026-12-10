//! The wire format of a DNS message: the header, the reader of a name and
//! of a question, and the builders of a query and of an error response.

/// DNS header length.
pub(super) const HEADER_LEN: usize = 12;

/// The maximum length of a domain name in wire format.
pub(super) const MAX_WIRE_NAME_LEN: usize = 255;

/// The maximum number of compression pointers that a name can follow.
pub(super) const MAX_POINTER_HOPS: usize = 32;

/// Header flag: the message is a response.
pub(super) const FLAG_QR: u8 = 0x80;
/// Header flag: the response is truncated.
pub(super) const FLAG_TC: u8 = 0x02;
/// Header flag: recursion desired.
pub(super) const FLAG_RD: u8 = 0x01;
/// Header flag (second byte): recursion available.
pub(super) const FLAG_RA: u8 = 0x80;

/// Response codes.
pub(super) mod rcode {
    pub(crate) const NOERROR: u8 = 0;
    pub(crate) const FORMERR: u8 = 1;
    pub(crate) const SERVFAIL: u8 = 2;
    pub(crate) const NXDOMAIN: u8 = 3;
    pub(crate) const NOTIMP: u8 = 4;
    pub(crate) const REFUSED: u8 = 5;
}

/// Record types that the server handles in a special way.
pub(super) mod rtype {
    pub(crate) const A: u16 = 1;
    pub(crate) const AAAA: u16 = 28;
    pub(crate) const OPT: u16 = 41;
    pub(crate) const IXFR: u16 = 251;
    pub(crate) const AXFR: u16 = 252;
}

/// The class IN.
pub(super) const CLASS_IN: u16 = 1;

/// The text name of a record type, for log and trace messages.
pub(super) fn qtype_name(qtype: u16) -> String {
    let name = match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        other => return format!("TYPE{other}"),
    };
    name.to_string()
}

/// An error in a DNS message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(super) enum WireError {
    #[error("the message is too short")]
    Truncated,
    #[error("a label length byte uses the reserved bits 0x40 or 0x80")]
    ReservedLabelType,
    #[error("a compression pointer is not permitted here")]
    UnexpectedPointer,
    #[error("a compression pointer does not point backward")]
    BadPointer,
    #[error("a label contains a dot or a byte that is not printable ASCII")]
    BadLabelByte,
    #[error("the name is longer than 255 bytes")]
    NameTooLong,
    #[error("the upstream response does not match the query")]
    Mismatch,
}

/// Read a big-endian `u16` at `pos`.
pub(super) fn read_u16(msg: &[u8], pos: usize) -> std::result::Result<u16, WireError> {
    match msg.get(pos..pos.saturating_add(2)) {
        Some([a, b]) => Ok(u16::from_be_bytes([*a, *b])),
        _ => Err(WireError::Truncated),
    }
}

/// Read a big-endian `u32` at `pos`.
pub(super) fn read_u32(msg: &[u8], pos: usize) -> std::result::Result<u32, WireError> {
    match msg.get(pos..pos.saturating_add(4)) {
        Some([a, b, c, d]) => Ok(u32::from_be_bytes([*a, *b, *c, *d])),
        _ => Err(WireError::Truncated),
    }
}

/// How to treat compression pointers in a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pointers {
    /// Pointers are not permitted (a name in the question of a query).
    Forbidden,
    /// Pointers are permitted (names in a response).
    Allowed,
}

/// How to treat the bytes of a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LabelBytes {
    /// Accept only printable ASCII without `.` (names that the server uses).
    Strict,
    /// Accept all bytes (owner names of records that the server skips).
    Any,
}

/// Read a domain name at `start`.
///
/// Returns the name in text form (labels joined with `.`) and the position
/// after the name in the message.
pub(super) fn read_name(
    msg: &[u8],
    start: usize,
    pointers: Pointers,
    bytes: LabelBytes,
) -> std::result::Result<(String, usize), WireError> {
    let mut pos = start;
    let mut after: Option<usize> = None;
    let mut hops = 0usize;
    let mut wire_len = 0usize;
    let mut labels: Vec<String> = Vec::new();

    loop {
        let len_byte = *msg.get(pos).ok_or(WireError::Truncated)?;
        match len_byte >> 6 {
            0b00 => {
                let len = usize::from(len_byte);
                wire_len = wire_len.saturating_add(len).saturating_add(1);
                if wire_len > MAX_WIRE_NAME_LEN {
                    return Err(WireError::NameTooLong);
                }
                if len == 0 {
                    pos = pos.saturating_add(1);
                    break;
                }
                let first = pos.saturating_add(1);
                let label = msg
                    .get(first..first.saturating_add(len))
                    .ok_or(WireError::Truncated)?;
                if bytes == LabelBytes::Strict
                    && label.iter().any(|b| *b == b'.' || !b.is_ascii_graphic())
                {
                    return Err(WireError::BadLabelByte);
                }
                labels.push(String::from_utf8_lossy(label).into_owned());
                pos = first.saturating_add(len);
            }
            0b11 => {
                if pointers == Pointers::Forbidden {
                    return Err(WireError::UnexpectedPointer);
                }
                let low = *msg.get(pos.saturating_add(1)).ok_or(WireError::Truncated)?;
                let target = (usize::from(len_byte & 0x3F) << 8) | usize::from(low);
                if after.is_none() {
                    after = Some(pos.saturating_add(2));
                }
                hops = hops.saturating_add(1);
                if target >= pos || hops > MAX_POINTER_HOPS {
                    return Err(WireError::BadPointer);
                }
                pos = target;
            }
            _ => return Err(WireError::ReservedLabelType),
        }
    }

    Ok((labels.join("."), after.unwrap_or(pos)))
}

/// The parsed question of a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Question {
    /// The name as the client sent it (labels joined with `.`).
    pub(super) name: String,
    pub(super) qtype: u16,
    pub(super) qclass: u16,
    /// The position after the question in the message.
    pub(super) end: usize,
}

/// Read the question at offset 12.
pub(super) fn read_question(
    msg: &[u8],
    pointers: Pointers,
) -> std::result::Result<Question, WireError> {
    let (name, pos) = read_name(msg, HEADER_LEN, pointers, LabelBytes::Strict)?;
    let qtype = read_u16(msg, pos)?;
    let qclass = read_u16(msg, pos.saturating_add(2))?;
    Ok(Question {
        name,
        qtype,
        qclass,
        end: pos.saturating_add(4),
    })
}

/// Build a query for `name` and `qtype` with the transaction ID `id`.
pub(super) fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut query = Vec::with_capacity(HEADER_LEN.saturating_add(name.len()).saturating_add(6));
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[FLAG_RD, 0x00]); // Standard query, recursion desired
    query.extend_from_slice(&[0x00, 0x01]); // QDCOUNT: 1
    query.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN, NS, AR
    for label in name.split('.').filter(|l| !l.is_empty()) {
        // `DomainName` limits a label to 63 bytes.
        query.push(u8::try_from(label.len()).unwrap_or(63));
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0); // Root label
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&CLASS_IN.to_be_bytes());
    query
}

/// Build a response without answers, with the response code `code`.
///
/// If `question_end` is `Some`, the response repeats the question of the
/// query; otherwise its QDCOUNT is 0.
pub(super) fn build_error_response(query: &[u8], question_end: Option<usize>, code: u8) -> Vec<u8> {
    let mut response = Vec::with_capacity(query.len().max(HEADER_LEN));
    response.extend_from_slice(query.get(..2).unwrap_or(&[0, 0])); // ID
    let rd = query.get(2).map_or(0, |f| f & FLAG_RD);
    let opcode = query.get(2).map_or(0, |f| f & 0x78);
    response.push(FLAG_QR | opcode | rd);
    response.push(FLAG_RA | (code & 0x0F));
    let question = question_end.and_then(|end| query.get(HEADER_LEN..end));
    let qdcount: u16 = u16::from(question.is_some());
    response.extend_from_slice(&qdcount.to_be_bytes());
    response.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN, NS, AR
    if let Some(question) = question {
        response.extend_from_slice(question);
    }
    response
}

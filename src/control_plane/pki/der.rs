// Copyright 2026 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! A reader of DER, the encoding of certificates and TRCs. It reads the elements in place, without copying them.

/// The tags of the elements that the PKI reads.
pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const CONTEXT_SPECIFIC: u8 = 0x80;
pub const CONSTRUCTED: u8 = 0x20;

/// A malformed encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerError;

pub type DerResult<T> = std::result::Result<T, DerError>;

/// Reads the elements of an encoding one after the other.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf }
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The bytes that have not been read.
    pub fn rest(&self) -> &'a [u8] {
        self.buf
    }

    /// The tag of the next element, if there is one.
    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    /// Reads the next element. Returns its tag, its content and the whole element with its tag and length.
    pub fn any(&mut self) -> DerResult<(u8, &'a [u8], &'a [u8])> {
        let start = self.buf;
        let (&tag, rest) = self.buf.split_first().ok_or(DerError)?;
        if tag & 0x1f == 0x1f {
            // Tags of more than one byte are not used
            return Err(DerError);
        }
        let (&first, mut rest) = rest.split_first().ok_or(DerError)?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 || rest.len() < n {
                return Err(DerError);
            }
            let mut len = 0usize;
            for &b in &rest[..n] {
                len = (len << 8) | usize::from(b);
            }
            rest = &rest[n..];
            len
        };
        if rest.len() < len {
            return Err(DerError);
        }
        let (content, rest) = rest.split_at(len);
        let element = &start[..start.len() - rest.len()];
        self.buf = rest;
        Ok((tag, content, element))
    }

    /// Reads the next element, which must have the tag, and returns its content.
    pub fn read(&mut self, tag: u8) -> DerResult<&'a [u8]> {
        let (t, content, _) = self.any()?;
        if t != tag {
            return Err(DerError);
        }
        Ok(content)
    }

    /// Like [`Reader::read`], and returns the whole element with its tag and length too.
    pub fn read_element(&mut self, tag: u8) -> DerResult<(&'a [u8], &'a [u8])> {
        let (t, content, element) = self.any()?;
        if t != tag {
            return Err(DerError);
        }
        Ok((content, element))
    }

    /// Reads the next element if it has the tag.
    pub fn read_optional(&mut self, tag: u8) -> DerResult<Option<&'a [u8]>> {
        if self.peek_tag() == Some(tag) { self.read(tag).map(Some) } else { Ok(None) }
    }

    /// Reads a sequence and returns a reader of its elements.
    pub fn sequence(&mut self) -> DerResult<Reader<'a>> {
        self.read(SEQUENCE).map(Reader::new)
    }

    /// Reads an integer that fits into an i64.
    pub fn integer(&mut self) -> DerResult<i64> {
        let content = self.read(INTEGER)?;
        if content.is_empty() || content.len() > 8 {
            return Err(DerError);
        }
        // Sign-extend the first byte
        let mut value: i64 = if content[0] & 0x80 != 0 { -1 } else { 0 };
        for &b in content {
            value = (value << 8) | i64::from(b);
        }
        Ok(value)
    }

    /// Reads a boolean.
    pub fn boolean(&mut self) -> DerResult<bool> {
        match self.read(BOOLEAN)? {
            [0] => Ok(false),
            [_] => Ok(true),
            _ => Err(DerError),
        }
    }

    /// Reads a boolean if the next element is one, otherwise returns the default.
    pub fn boolean_or(&mut self, default: bool) -> DerResult<bool> {
        if self.peek_tag() == Some(BOOLEAN) { self.boolean() } else { Ok(default) }
    }

    /// Reads an object identifier and returns its content.
    pub fn oid(&mut self) -> DerResult<&'a [u8]> {
        self.read(OID)
    }

    /// Reads an AlgorithmIdentifier and returns the OID of the algorithm and the encoding of its parameters, if any.
    pub fn algorithm(&mut self) -> DerResult<(&'a [u8], Option<&'a [u8]>)> {
        let mut seq = self.sequence()?;
        let oid = seq.oid()?;
        let params = if seq.is_empty() { None } else { Some(seq.any()?.2) };
        Ok((oid, params))
    }

    /// Reads a UTCTime or a GeneralizedTime, as seconds since 1970-01-01 UTC.
    pub fn time(&mut self) -> DerResult<i64> {
        let (tag, content, _) = self.any()?;
        let (year, rest) = match tag {
            UTC_TIME if content.len() == 13 => {
                let year = digits(&content[..2])?;
                (if year < 50 { 2000 + year } else { 1900 + year }, &content[2..])
            }
            GENERALIZED_TIME if content.len() == 15 => (digits(&content[..4])?, &content[4..]),
            _ => return Err(DerError),
        };
        if rest[10] != b'Z' {
            return Err(DerError);
        }
        let month = digits(&rest[0..2])?;
        let day = digits(&rest[2..4])?;
        let hour = digits(&rest[4..6])?;
        let min = digits(&rest[6..8])?;
        let sec = digits(&rest[8..10])?;
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
            return Err(DerError);
        }
        Ok(to_time(year, month, day, hour, min, sec))
    }
}

fn digits(s: &[u8]) -> DerResult<i64> {
    let mut value = 0i64;
    for &c in s {
        if !c.is_ascii_digit() {
            return Err(DerError);
        }
        value = value * 10 + i64::from(c - b'0');
    }
    Ok(value)
}

/// The number of days since 1970-01-01 of a date, see <https://howardhinnant.github.io/date_algorithms.html>.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146097 + day_of_era - 719468
}

/// The time of a date and time in UTC, in seconds since 1970-01-01.
pub fn to_time(year: i64, month: i64, day: i64, hour: i64, min: i64, sec: i64) -> i64 {
    days_from_civil(year, month, day) * 86400 + hour * 3600 + min * 60 + sec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_nested_elements() {
        // SEQUENCE { INTEGER 5, BOOLEAN true, OCTET STRING 01 02 }
        let buf = [0x30, 0x0a, 0x02, 0x01, 0x05, 0x01, 0x01, 0xff, 0x04, 0x02, 0x01, 0x02];
        let mut r = Reader::new(&buf);
        let mut seq = r.sequence().unwrap();
        assert!(r.is_empty());
        assert_eq!(seq.integer(), Ok(5));
        assert_eq!(seq.boolean(), Ok(true));
        assert_eq!(seq.read(OCTET_STRING), Ok(&[1u8, 2][..]));
        assert!(seq.is_empty());
    }

    #[test]
    fn rejects_truncated_elements() {
        assert_eq!(Reader::new(&[0x30, 0x03, 0x02, 0x01]).any().unwrap_err(), DerError);
        assert_eq!(Reader::new(&[0x30]).any().unwrap_err(), DerError);
        assert_eq!(Reader::new(&[0x30, 0x81]).any().unwrap_err(), DerError);
    }

    #[test]
    fn reads_long_lengths() {
        let mut buf = vec![0x04, 0x82, 0x01, 0x00];
        buf.extend_from_slice(&[7u8; 256]);
        assert_eq!(Reader::new(&buf).read(OCTET_STRING).unwrap().len(), 256);
    }

    #[test]
    fn reads_negative_integers() {
        assert_eq!(Reader::new(&[0x02, 0x01, 0xff]).integer(), Ok(-1));
        assert_eq!(Reader::new(&[0x02, 0x02, 0x00, 0x80]).integer(), Ok(128));
    }

    #[test]
    fn reads_times() {
        assert_eq!(Reader::new(b"\x18\x0f20261111151424Z").time(), Ok(1794410064));
        assert_eq!(Reader::new(b"\x17\x0d261111151424Z").time(), Ok(1794410064));
        assert_eq!(Reader::new(b"\x18\x0f20261311151424Z").time(), Err(DerError));
        assert_eq!(Reader::new(b"\x18\x0f2026111115142aZ").time(), Err(DerError));
    }
}

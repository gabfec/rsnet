// Copyright 2024 ETH Zurich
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

//! ISD-AS identifiers (IA).

use std::fmt;
use std::str::FromStr;

use crate::error::{Error, Result};

/// The number of bits of the ISD part of an IA.
pub const ISD_BITS: u32 = 16;
/// The number of bits of the AS part of an IA.
pub const AS_BITS: u32 = 48;
/// The maximum ISD.
pub const MAX_ISD: u16 = u16::MAX;
/// The maximum AS.
pub const MAX_AS: u64 = (1 << AS_BITS) - 1;
/// The number of bytes of an IA on the wire.
pub const IA_BYTES: usize = 8;
/// The maximum length a string representation of an IA may require (including a null terminator).
pub const IA_STRLEN: usize = 21;

/// A fully qualified AS identifier called IA.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ia(pub u64);

impl Ia {
    /// Builds an IA from an ISD and an AS. Bits of the AS above 48 are discarded.
    pub const fn new(isd: u16, asn: u64) -> Ia {
        Ia(((isd as u64) << AS_BITS) | (asn & MAX_AS))
    }

    /// The ISD of the IA.
    pub const fn isd(self) -> u16 {
        (self.0 >> AS_BITS) as u16
    }

    /// The AS of the IA.
    pub const fn asn(self) -> u64 {
        self.0 & MAX_AS
    }

    /// The wildcard IA of the ISD of the IA (AS 0).
    pub const fn to_wildcard(self) -> Ia {
        Ia::new(self.isd(), 0)
    }

    /// Whether the ISD or the AS is 0.
    pub const fn is_wildcard(self) -> bool {
        self.isd() == 0 || self.asn() == 0
    }

    /// Parses an IA string like `1-ff00:0:110` or `71-88`.
    pub fn parse(s: &str) -> Result<Ia> {
        let (isd_str, as_str) = s.split_once('-').ok_or(Error::InvalidIsdAsStr)?;
        if isd_str.is_empty() {
            return Err(Error::InvalidIsdAsStr);
        }
        let isd: u16 = isd_str.parse().map_err(|_| Error::InvalidIsdAsStr)?;
        let asn = parse_as(as_str)?;
        Ok(Ia::new(isd, asn))
    }
}

fn parse_as(s: &str) -> Result<u64> {
    if s.contains(':') {
        let mut parts = s.split(':');
        let mut asn: u64 = 0;
        for _ in 0..3 {
            let part = parts.next().ok_or(Error::InvalidIsdAsStr)?;
            if part.is_empty() || part.len() > 4 {
                return Err(Error::InvalidIsdAsStr);
            }
            let value = u16::from_str_radix(part, 16).map_err(|_| Error::InvalidIsdAsStr)?;
            asn = (asn << 16) | u64::from(value);
        }
        if parts.next().is_some() {
            return Err(Error::InvalidIsdAsStr);
        }
        Ok(asn)
    } else {
        let asn: u64 = s.parse().map_err(|_| Error::InvalidIsdAsStr)?;
        Ok(asn)
    }
}

impl FromStr for Ia {
    type Err = Error;

    fn from_str(s: &str) -> Result<Ia> {
        Ia::parse(s)
    }
}

impl fmt::Display for Ia {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let asn = self.asn();
        let first = (asn >> 32) & 0xffff;
        if first == 0 {
            write!(f, "{}-{}", self.isd(), asn as u32)
        } else {
            write!(f, "{}-{:x}:{:x}:{:x}", self.isd(), first, (asn >> 16) & 0xffff, asn & 0xffff)
        }
    }
}

impl From<u64> for Ia {
    fn from(v: u64) -> Ia {
        Ia(v)
    }
}

impl From<Ia> for u64 {
    fn from(ia: Ia) -> u64 {
        ia.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ia_from_isd_as() {
        assert_eq!(Ia::new(0x2, 0xff0000000222), Ia(0x2ff0000000222));
    }

    #[test]
    fn ia_from_isd_as_too_large_as() {
        assert_eq!(Ia::new(0x2, 0x55ff0000000222), Ia(0x2ff0000000222));
    }

    #[test]
    fn get_isd() {
        assert_eq!(Ia(0x2ff0000000222).isd(), 0x2);
    }

    #[test]
    fn get_as() {
        assert_eq!(Ia(0x2ff0000000222).asn(), 0xff0000000222);
    }

    #[test]
    fn to_wildcard() {
        assert_eq!(Ia(0x2ff0000000222).to_wildcard().asn(), 0);
        assert_eq!(Ia(0x2ff0000000222).to_wildcard().isd(), 2);
    }

    #[test]
    fn is_wildcard() {
        let ia = Ia(0x2ff0000000222);
        assert!(!ia.is_wildcard());
        assert!(ia.to_wildcard().is_wildcard());
        assert!(Ia(0x2000000000000).is_wildcard());
        assert!(Ia(0x0ff0000000222).is_wildcard());
        assert!(Ia(0).is_wildcard());
    }

    #[test]
    fn parse_ia() {
        assert_eq!(Ia::parse("2-ff00:0:222").unwrap(), Ia(0x2ff0000000222));
        assert_eq!(Ia::parse("71-88").unwrap(), Ia(0x47000000000058));
        assert_eq!(Ia::parse("64-196722").unwrap(), Ia(0x40000000030072));
    }

    #[test]
    fn parse_invalid() {
        for s in ["", "2", "-1", "2-", "x-1", "65536-1", "1-ff00:0", "1-ff00:0:1:2", "1-g:0:0", "1--1"] {
            assert_eq!(Ia::parse(s), Err(Error::InvalidIsdAsStr), "{s:?}");
        }
    }

    #[test]
    fn display() {
        assert_eq!(Ia(0x2ff0000000222).to_string(), "2-ff00:0:222");
        assert_eq!(Ia(0x47000000000058).to_string(), "71-88");
        assert_eq!(Ia(0x40000000030072).to_string(), "64-196722");
        assert!(Ia(u64::MAX).to_string().len() < IA_STRLEN);
    }
}

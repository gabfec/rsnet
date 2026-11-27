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

//! The SCION info field.

pub const INFO_LEN: usize = 8;

/// An info field of a SCION path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InfoField {
    pub peer: bool,
    pub cons_dir: bool,
    pub seg_id: u16,
    pub timestamp: u32,
}

impl InfoField {
    /// Serializes the info field into the first `INFO_LEN` bytes of `buf`.
    pub fn serialize(&self, buf: &mut [u8]) {
        buf[0] = 0;
        if self.cons_dir {
            buf[0] |= 0x1;
        }
        if self.peer {
            buf[0] |= 0x2;
        }
        buf[1] = 0; // reserved
        buf[2..4].copy_from_slice(&self.seg_id.to_be_bytes());
        buf[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
    }

    /// Deserializes an info field from the first `INFO_LEN` bytes of `buf`.
    pub fn deserialize(buf: &[u8]) -> InfoField {
        InfoField {
            cons_dir: buf[0] & 0x1 == 0x1,
            peer: buf[0] & 0x2 == 0x2,
            seg_id: u16::from_be_bytes([buf[2], buf[3]]),
            timestamp: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUF: [u8; 8] = [0x01, 0x00, 0x3b, 0xfa, 0x67, 0x36, 0x0e, 0xff];

    #[test]
    fn serialize_info_field() {
        let info = InfoField { peer: false, cons_dir: true, seg_id: 0x3bfa, timestamp: 1731596031 };
        let mut buf = [0u8; 8];
        info.serialize(&mut buf);
        assert_eq!(buf, BUF);
    }

    #[test]
    fn deserialize_info_field() {
        let info = InfoField::deserialize(&BUF);
        assert!(!info.peer);
        assert!(info.cons_dir);
        assert_eq!(info.seg_id, 0x3bfa);
        assert_eq!(info.timestamp, 1731596031);
    }

    #[test]
    fn info_field_flags() {
        for (peer, cons_dir, flags) in [(false, false, 0u8), (false, true, 1), (true, false, 2), (true, true, 3)] {
            let info = InfoField { peer, cons_dir, ..Default::default() };
            let mut buf = [0u8; INFO_LEN];
            info.serialize(&mut buf);
            assert_eq!(buf[0], flags);
            let parsed = InfoField::deserialize(&buf);
            assert_eq!(parsed.peer, peer);
            assert_eq!(parsed.cons_dir, cons_dir);
        }
    }

    #[test]
    fn info_field_round_trip_extremes() {
        let info = InfoField { peer: true, cons_dir: true, seg_id: u16::MAX, timestamp: u32::MAX };
        let mut buf = [0u8; INFO_LEN];
        info.serialize(&mut buf);
        assert_eq!(InfoField::deserialize(&buf), info);
    }

    #[test]
    fn deserialize_info_field_ignores_reserved_bits() {
        let parsed = InfoField::deserialize(&[0xfc, 0xff, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02]);
        assert!(!parsed.peer);
        assert!(!parsed.cons_dir);
        assert_eq!(parsed.seg_id, 1);
        assert_eq!(parsed.timestamp, 2);
    }
}

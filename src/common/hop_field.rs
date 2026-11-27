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

//! The SCION hop field.

pub const MAC_LEN: usize = 6;
pub const HOP_LEN: usize = 12;

/// A hop field of a SCION path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HopField {
    pub ingress_router_alert: bool,
    pub egress_router_alert: bool,
    pub exp_time: u8,
    pub cons_ingress: u16,
    pub cons_egress: u16,
    pub mac: [u8; MAC_LEN],
}

impl HopField {
    /// Serializes the hop field into the first `HOP_LEN` bytes of `buf`.
    pub fn serialize(&self, buf: &mut [u8]) {
        buf[0] = 0;
        if self.egress_router_alert {
            buf[0] |= 0x1;
        }
        if self.ingress_router_alert {
            buf[0] |= 0x2;
        }
        buf[1] = self.exp_time;
        buf[2..4].copy_from_slice(&self.cons_ingress.to_be_bytes());
        buf[4..6].copy_from_slice(&self.cons_egress.to_be_bytes());
        buf[6..6 + MAC_LEN].copy_from_slice(&self.mac);
    }

    /// Deserializes a hop field from the first `HOP_LEN` bytes of `buf`.
    pub fn deserialize(buf: &[u8]) -> HopField {
        let mut mac = [0u8; MAC_LEN];
        mac.copy_from_slice(&buf[6..6 + MAC_LEN]);
        HopField {
            egress_router_alert: buf[0] & 0x1 == 0x1,
            ingress_router_alert: buf[0] & 0x2 == 0x2,
            exp_time: buf[1],
            cons_ingress: u16::from_be_bytes([buf[2], buf[3]]),
            cons_egress: u16::from_be_bytes([buf[4], buf[5]]),
            mac,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUF: [u8; 12] = [0x00, 0x3f, 0x01, 0x2d, 0x00, 0x00, 0x60, 0xe4, 0xba, 0xd9, 0xf1, 0xbe];
    const MAC: [u8; 6] = [0x60, 0xe4, 0xba, 0xd9, 0xf1, 0xbe];

    #[test]
    fn serialize_hop_field() {
        let hop = HopField { exp_time: 63, cons_ingress: 301, cons_egress: 0, mac: MAC, ..Default::default() };
        let mut buf = [0u8; 12];
        hop.serialize(&mut buf);
        assert_eq!(buf, BUF);
    }

    #[test]
    fn deserialize_hop_field() {
        let hop = HopField::deserialize(&BUF);
        assert!(!hop.ingress_router_alert && !hop.egress_router_alert);
        assert_eq!(hop.exp_time, 63);
        assert_eq!(hop.cons_ingress, 301);
        assert_eq!(hop.cons_egress, 0);
        assert_eq!(hop.mac, MAC);
    }

    #[test]
    fn hop_field_router_alerts() {
        for (ingress, egress, flags) in [(false, false, 0u8), (false, true, 1), (true, false, 2), (true, true, 3)] {
            let hop = HopField { ingress_router_alert: ingress, egress_router_alert: egress, ..Default::default() };
            let mut buf = [0u8; HOP_LEN];
            hop.serialize(&mut buf);
            assert_eq!(buf[0], flags);
            let parsed = HopField::deserialize(&buf);
            assert_eq!(parsed.ingress_router_alert, ingress);
            assert_eq!(parsed.egress_router_alert, egress);
        }
    }

    #[test]
    fn hop_field_round_trip_extremes() {
        let hop = HopField {
            exp_time: u8::MAX,
            cons_ingress: u16::MAX,
            cons_egress: u16::MAX,
            mac: [0xff; MAC_LEN],
            ..Default::default()
        };
        let mut buf = [0u8; HOP_LEN];
        hop.serialize(&mut buf);
        assert_eq!(HopField::deserialize(&buf), hop);
    }
}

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

//! The SCION header of a packet and its serialization.
//!
//! Documentation of the fields is copied from
//! <https://github.com/scionproto/scion/blob/a1ed6246ecd6beae9c82544032de4f9fecab1058/pkg/slayers/scion.go#L90>.
//!
//! Neither serializing nor deserializing allocates memory: the path header and the payload are not copied, they are
//! sent from where they are (see the vectors of `sendmsg` in the socket) and point into the received buffer.

use crate::data_plane::path::PathType;
use crate::error::{Error, Result};
use crate::ia::{IA_BYTES, Ia};

pub const LINE_LEN: usize = 4;
pub const CMN_HDR_LEN: usize = 12;
pub const MAX_HDR_LEN: usize = u8::MAX as usize * LINE_LEN;
pub const MAX_RAW_ADDR_LEN: usize = 16;
/// The maximum length of the common and the address header, which [`Packet::serialize`] writes (the path is not part
/// of it).
pub const MAX_CMN_ADDR_HDR_LEN: usize = CMN_HDR_LEN + 2 * IA_BYTES + 2 * MAX_RAW_ADDR_LEN;

/// AddrType T = 0, L = 0: a 4 byte IP address.
pub const ADDR_TYPE_T4IP: u8 = 0;
/// AddrType T = 0, L = 3: a 16 byte IP address.
pub const ADDR_TYPE_T16IP: u8 = 3;

/// The SCION header of a packet.
#[derive(Clone, Copy, Debug, Default)]
pub struct Packet<'a> {
    /// The version of the SCION header. Currently, only 0 is supported.
    pub version: u8,
    /// The traffic class.
    pub traffic_class: u8,
    /// A 20-bit field used by a source to label sequences of packets to be treated in the network as a single flow.
    pub flow_id: u32,
    /// The type of the first header after the SCION header (a layer-4 protocol or an extension).
    pub next_hdr: u8,
    /// The length of the payload in bytes.
    pub payload_len: u16,
    /// The type of the path.
    pub path_type: u8,
    pub dst_addr_type: u8,
    pub src_addr_type: u8,
    pub dst_ia: Ia,
    pub src_ia: Ia,
    pub raw_dst_addr: [u8; MAX_RAW_ADDR_LEN],
    pub raw_dst_addr_len: u8,
    pub raw_src_addr: [u8; MAX_RAW_ADDR_LEN],
    pub raw_src_addr_len: u8,
    /// The path header. Empty if the path type is empty. It points to the path the packet is sent over or into the
    /// buffer the packet was deserialized from; serializing does not write it.
    pub path_hdr: &'a [u8],
    /// The payload that is in the deserialized buffer, from the end of the header to the end of the buffer (it can be
    /// longer or shorter than `payload_len`). Serializing does not use it.
    pub payload: &'a [u8],
}

/// The number of bytes required to represent an address of the given address type.
pub fn addr_type_len(addr_type: u8) -> usize {
    LINE_LEN * (1 + usize::from(addr_type & 0x3))
}

impl<'a> Packet<'a> {
    /// The raw destination address.
    pub fn raw_dst_addr(&self) -> &[u8] {
        &self.raw_dst_addr[..usize::from(self.raw_dst_addr_len)]
    }

    /// The raw source address.
    pub fn raw_src_addr(&self) -> &[u8] {
        &self.raw_src_addr[..usize::from(self.raw_src_addr_len)]
    }

    /// Sets the raw destination address (4 or 16 bytes) and its address type.
    pub fn set_dst_addr(&mut self, addr_type: u8, raw: &[u8]) {
        self.dst_addr_type = addr_type;
        self.raw_dst_addr[..raw.len()].copy_from_slice(raw);
        self.raw_dst_addr_len = raw.len() as u8;
    }

    /// Sets the raw source address (4 or 16 bytes) and its address type.
    pub fn set_src_addr(&mut self, addr_type: u8, raw: &[u8]) {
        self.src_addr_type = addr_type;
        self.raw_src_addr[..raw.len()].copy_from_slice(raw);
        self.raw_src_addr_len = raw.len() as u8;
    }

    /// The number of bytes of the address part of the SCION header.
    pub fn addr_hdr_len(&self) -> usize {
        2 * IA_BYTES + addr_type_len(self.dst_addr_type) + addr_type_len(self.src_addr_type)
    }

    /// The number of bytes of the path part of the SCION header.
    pub fn path_hdr_len(&self) -> usize {
        self.path_hdr.len()
    }

    /// The number of bytes of the SCION header, with its path.
    pub fn hdr_len(&self) -> usize {
        CMN_HDR_LEN + self.addr_hdr_len() + self.path_hdr_len()
    }

    /// The number of bytes of the packet.
    pub fn len(&self) -> usize {
        self.hdr_len() + usize::from(self.payload_len)
    }

    /// Serializes the common and the address header into `buf`, without the path header and the payload that follow
    /// them, and returns the number of bytes written. The header length in the common header includes the path.
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize> {
        let total_hdr_len = self.hdr_len();
        if total_hdr_len > MAX_HDR_LEN {
            return Err(Error::MaxHdrLenExceeded);
        }
        debug_assert_eq!(total_hdr_len % LINE_LEN, 0);

        let cmn_addr_hdr_len = CMN_HDR_LEN + self.addr_hdr_len();
        if cmn_addr_hdr_len > buf.len() {
            return Err(Error::BufTooSmall);
        }

        let first_line = (u32::from(self.version) << 28)
            | (u32::from(self.traffic_class) << 20)
            | (self.flow_id & 0xfffff);
        buf[0..4].copy_from_slice(&first_line.to_be_bytes());
        buf[4] = self.next_hdr;
        buf[5] = (total_hdr_len / 4) as u8;
        buf[6..8].copy_from_slice(&self.payload_len.to_be_bytes());
        buf[8] = self.path_type;
        buf[9] = (self.dst_addr_type << 4) | self.src_addr_type;
        buf[10..12].copy_from_slice(&0u16.to_be_bytes());

        let mut offset = CMN_HDR_LEN;
        buf[offset..offset + IA_BYTES].copy_from_slice(&self.dst_ia.0.to_be_bytes());
        offset += IA_BYTES;
        buf[offset..offset + IA_BYTES].copy_from_slice(&self.src_ia.0.to_be_bytes());
        offset += IA_BYTES;

        let dst_addr_bytes = addr_type_len(self.dst_addr_type);
        assert_eq!(dst_addr_bytes, usize::from(self.raw_dst_addr_len));
        buf[offset..offset + dst_addr_bytes].copy_from_slice(self.raw_dst_addr());
        offset += dst_addr_bytes;

        let src_addr_bytes = addr_type_len(self.src_addr_type);
        assert_eq!(src_addr_bytes, usize::from(self.raw_src_addr_len));
        buf[offset..offset + src_addr_bytes].copy_from_slice(self.raw_src_addr());

        Ok(cmn_addr_hdr_len)
    }

    /// Deserializes the SCION header of a packet. The buffer does not need to contain the payload, which can continue
    /// in another buffer: [`Packet::payload`] is the rest of the buffer and `payload_len` the length the header
    /// announces. Nothing is copied, the path header and the payload point into the buffer.
    pub fn deserialize(buf: &'a [u8]) -> Result<Packet<'a>> {
        if buf.len() < CMN_HDR_LEN {
            // Packet shorter than common header, i.e. incomplete packet
            return Err(Error::NotEnoughData);
        }

        let first_line = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let version = ((first_line >> 28) & 0xff) as u8;
        if version != 0 {
            // Only version 0 of the SCION header is defined
            return Err(Error::PacketFieldInvalid);
        }

        let mut packet = Packet {
            version,
            traffic_class: ((first_line >> 20) & 0xff) as u8,
            flow_id: first_line & 0xfffff,
            next_hdr: buf[4],
            payload_len: u16::from_be_bytes([buf[6], buf[7]]),
            path_type: buf[8],
            dst_addr_type: (buf[9] >> 4) & 0xf,
            src_addr_type: buf[9] & 0xf,
            ..Default::default()
        };

        let dst_addr_len = addr_type_len(packet.dst_addr_type);
        let src_addr_len = addr_type_len(packet.src_addr_type);
        let addr_hdr_len = packet.addr_hdr_len();

        let addr_buf = &buf[CMN_HDR_LEN..];
        if addr_buf.len() < addr_hdr_len {
            return Err(Error::BufTooSmall);
        }
        packet.dst_ia = Ia(u64::from_be_bytes(addr_buf[0..8].try_into().unwrap()));
        packet.src_ia = Ia(u64::from_be_bytes(addr_buf[8..16].try_into().unwrap()));
        let mut offset = 2 * IA_BYTES;
        packet.raw_dst_addr[..dst_addr_len].copy_from_slice(&addr_buf[offset..offset + dst_addr_len]);
        packet.raw_dst_addr_len = dst_addr_len as u8;
        offset += dst_addr_len;
        packet.raw_src_addr[..src_addr_len].copy_from_slice(&addr_buf[offset..offset + src_addr_len]);
        packet.raw_src_addr_len = src_addr_len as u8;

        let current_offset = CMN_HDR_LEN + addr_hdr_len;
        let hdr_bytes = usize::from(buf[5]) * LINE_LEN;
        if current_offset > hdr_bytes {
            // packet hdr_len invalid
            return Err(Error::PacketFieldInvalid);
        }
        let path_hdr_len = hdr_bytes - current_offset;

        if packet.path_type == PathType::Empty as u8 && path_hdr_len != 0 {
            // an empty path has no path header
            return Err(Error::PacketFieldInvalid);
        }
        if current_offset + path_hdr_len > buf.len() {
            // missing part of the path
            return Err(Error::NotEnoughData);
        }

        packet.path_hdr = &buf[current_offset..current_offset + path_hdr_len];
        packet.payload = &buf[current_offset + path_hdr_len..];
        Ok(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_plane::udp::{UDP_HDR_LEN, Udp};

    const SCION_PATH: [u8; 100] = [
        0x00, 0x00, 0x20, 0x82, 0x00, 0x00, 0x36, 0x72, 0x67, 0x37, 0x5e, 0xfc, 0x00, 0x00, 0x6d, 0x1d, 0x67, 0x37,
        0x5e, 0xb3, 0x01, 0x00, 0xf9, 0x5f, 0x67, 0x37, 0x5e, 0xae, 0x00, 0x3f, 0x00, 0x02, 0x00, 0x00, 0x87, 0x2d,
        0x92, 0x63, 0xd1, 0x97, 0x00, 0x3f, 0x00, 0x00, 0x01, 0xf4, 0xae, 0xe2, 0x32, 0xfe, 0xe4, 0xdf, 0x00, 0x3f,
        0x01, 0xf6, 0x00, 0x00, 0x31, 0x76, 0xc2, 0x99, 0x18, 0xf2, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x03, 0xe1, 0x00,
        0x16, 0xdf, 0xd5, 0x4b, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x04, 0x25, 0x66, 0x37, 0x02, 0x8d, 0xda, 0x00, 0x3f,
        0x00, 0x03, 0x00, 0x00, 0x2c, 0xad, 0xf3, 0x51, 0xb8, 0xbd,
    ];

    // A SCION packet with an empty path, IPv4 addresses and a 3 byte payload "abc".
    const EMPTY_PATH_PACKET: [u8; 39] = [
        0x00, 0x00, 0x00, 0x01, 0x11, 0x09, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00, 0x00, 0x00,
        0x01, 0x21, 0x00, 0x02, 0xff, 0x00, 0x00, 0x00, 0x02, 0x21, 0x7f, 0x00, 0x00, 0x66, 0x7f, 0x00, 0x00, 0xbd,
        0x61, 0x62, 0x63,
    ];
    const EMPTY_PATH_HDR_LEN: usize = 36;
    const PROTO_UDP: u8 = 17;

    fn base_packet(path_type: PathType, path_hdr: &[u8]) -> Packet<'_> {
        let mut p = Packet {
            flow_id: 1,
            next_hdr: PROTO_UDP,
            path_type: path_type as u8,
            dst_ia: Ia(0x1ff0000000121),
            src_ia: Ia(0x2ff0000000221),
            path_hdr,
            ..Default::default()
        };
        p.set_dst_addr(ADDR_TYPE_T4IP, &[0x7f, 0, 0, 0x66]);
        p.set_src_addr(ADDR_TYPE_T4IP, &[0x7f, 0, 0, 0xbd]);
        p
    }

    fn empty_path_packet() -> Packet<'static> {
        let mut p = base_packet(PathType::Empty, &[]);
        p.payload_len = 3;
        p.payload = b"abc";
        p
    }

    #[test]
    fn serialize_scion_packet() {
        let mut packet = base_packet(PathType::Scion, &SCION_PATH);
        let data = b"abc";
        let udp = Udp { src_port: 31000, dst_port: 31000, data_length: data.len() as u16, data: &[] };
        // The payload is the UDP header followed by the data
        let mut payload = [0u8; UDP_HDR_LEN + 3];
        assert_eq!(udp.serialize(&mut payload), Ok(UDP_HDR_LEN));
        payload[UDP_HDR_LEN..].copy_from_slice(data);
        packet.payload_len = udp.len() as u16;

        let mut header = [0u8; MAX_HDR_LEN];
        let header_len = packet.serialize(&mut header).unwrap();

        let mut expected = vec![
            0x00, 0x00, 0x00, 0x01, 0x11, 0x22, 0x00, 0x0b, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00, 0x00,
            0x00, 0x01, 0x21, 0x00, 0x02, 0xff, 0x00, 0x00, 0x00, 0x02, 0x21, 0x7f, 0x00, 0x00, 0x66, 0x7f, 0x00,
            0x00, 0xbd,
        ];
        expected.extend_from_slice(&SCION_PATH);
        expected.extend_from_slice(&[0x79, 0x18, 0x79, 0x18, 0x00, 0x0b, 0x00, 0x00, 0x61, 0x62, 0x63]);

        // The path and the payload are not serialized, they follow the headers
        assert_eq!(header_len + packet.path_hdr_len() + usize::from(packet.payload_len), expected.len());
        assert_eq!(&header[..header_len], &expected[..header_len]);
        assert_eq!(&SCION_PATH[..], &expected[header_len..header_len + SCION_PATH.len()]);
        assert_eq!(&payload[..], &expected[header_len + SCION_PATH.len()..]);
    }

    #[test]
    fn deserialize_scion_packet() {
        // Path from AS 221 to AS 121 in the test topology
        let mut buf = vec![
            0x00, 0x00, 0x00, 0x01, 0x11, 0x22, 0x00, 0x0b, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00, 0x00,
            0x00, 0x01, 0x21, 0x00, 0x02, 0xff, 0x00, 0x00, 0x00, 0x02, 0x21, 0x7f, 0x00, 0x00, 0x66, 0x7f, 0x00,
            0x00, 0xbd,
        ];
        let mut path_buf = SCION_PATH.to_vec();
        path_buf[0] = 0x85;
        path_buf[6] = 0x98;
        path_buf[7] = 0x90;
        path_buf[14] = 0x8c;
        path_buf[22] = 0xdc;
        path_buf[23] = 0x39;
        buf.extend_from_slice(&path_buf);
        let udp_buf = [0x79, 0x18, 0x79, 0x18, 0x00, 0x0b, 0x48, 0xda];
        buf.extend_from_slice(&udp_buf);
        buf.extend_from_slice(b"abc");

        let packet = Packet::deserialize(&buf).unwrap();
        assert_eq!(packet.version, 0);
        assert_eq!(packet.traffic_class, 0);
        assert_eq!(packet.flow_id, 1);
        assert_eq!(packet.next_hdr, PROTO_UDP);
        assert_eq!(packet.payload_len, 11);
        assert_eq!(packet.path_type, PathType::Scion as u8);
        assert_eq!(packet.dst_addr_type, ADDR_TYPE_T4IP);
        assert_eq!(packet.src_addr_type, ADDR_TYPE_T4IP);
        assert_eq!(packet.dst_ia, Ia(0x1ff0000000121));
        assert_eq!(packet.src_ia, Ia(0x2ff0000000221));
        assert_eq!(packet.raw_dst_addr(), [0x7f, 0x00, 0x00, 0x66]);
        assert_eq!(packet.raw_src_addr(), [0x7f, 0x00, 0x00, 0xbd]);
        assert_eq!(packet.path_hdr, &path_buf[..]);
        assert_eq!(&packet.payload[..8], &udp_buf);

        // The packet points into the buffer, it copies nothing
        assert!(std::ptr::eq(packet.path_hdr.as_ptr(), buf[CMN_HDR_LEN + packet.addr_hdr_len()..].as_ptr()));
        assert!(std::ptr::eq(packet.payload.as_ptr(), buf[buf.len() - usize::from(packet.payload_len)..].as_ptr()));
    }

    #[test]
    fn packet_addr_type_len() {
        assert_eq!(addr_type_len(0), 4);
        assert_eq!(addr_type_len(1), 8);
        assert_eq!(addr_type_len(2), 12);
        assert_eq!(addr_type_len(3), 16);
    }

    #[test]
    fn serialize_scion_packet_empty_path() {
        let packet = empty_path_packet();
        let mut buf = [0u8; 39];
        let n = packet.serialize(&mut buf).unwrap();
        assert_eq!(n, EMPTY_PATH_HDR_LEN);
        assert_eq!(buf[..n], EMPTY_PATH_PACKET[..EMPTY_PATH_HDR_LEN]);
    }

    #[test]
    fn serialize_scion_packet_buffer_too_small() {
        let packet = empty_path_packet();
        let mut buf = [0u8; EMPTY_PATH_HDR_LEN - 1];
        assert_eq!(packet.serialize(&mut buf), Err(Error::BufTooSmall));
    }

    #[test]
    fn serialize_scion_packet_header_too_large() {
        // 12 + 24 + 1000 bytes exceeds the largest header the hdr_len field can express.
        let path = [0u8; 1000];
        let mut packet = empty_path_packet();
        packet.path_type = PathType::Scion as u8;
        packet.path_hdr = &path;
        let mut buf = [0u8; 39];
        assert_eq!(packet.serialize(&mut buf), Err(Error::MaxHdrLenExceeded));
    }

    #[test]
    fn deserialize_scion_packet_empty_path() {
        let packet = Packet::deserialize(&EMPTY_PATH_PACKET).unwrap();
        assert_eq!(packet.flow_id, 1);
        assert_eq!(packet.next_hdr, PROTO_UDP);
        assert_eq!(packet.path_type, PathType::Empty as u8);
        assert_eq!(packet.dst_ia, Ia(0x1ff0000000121));
        assert_eq!(packet.src_ia, Ia(0x2ff0000000221));
        assert!(packet.path_hdr.is_empty());
        assert_eq!(packet.payload_len, 3);
        assert_eq!(packet.payload, b"abc");
    }

    #[test]
    fn deserialize_scion_packet_shorter_than_common_header() {
        assert_eq!(Packet::deserialize(&EMPTY_PATH_PACKET[..CMN_HDR_LEN - 1]).unwrap_err(), Error::NotEnoughData);
    }

    #[test]
    fn deserialize_scion_packet_truncated_address_header() {
        assert_eq!(Packet::deserialize(&EMPTY_PATH_PACKET[..CMN_HDR_LEN + 15]).unwrap_err(), Error::BufTooSmall);
    }

    #[test]
    fn deserialize_scion_packet_hdr_len_shorter_than_headers() {
        let mut buf = EMPTY_PATH_PACKET;
        buf[5] = ((EMPTY_PATH_HDR_LEN - 4) / 4) as u8;
        assert_eq!(Packet::deserialize(&buf).unwrap_err(), Error::PacketFieldInvalid);
    }

    // An empty path has no path header, so a hdr_len announcing extra bytes is malformed. It must not make the payload
    // be read from the wrong offset.
    #[test]
    fn deserialize_scion_packet_empty_path_with_path_header() {
        let mut buf = EMPTY_PATH_PACKET[..EMPTY_PATH_HDR_LEN].to_vec();
        buf[5] = ((EMPTY_PATH_HDR_LEN + 4) / 4) as u8;
        buf.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        buf.extend_from_slice(b"abc");
        assert_eq!(Packet::deserialize(&buf).unwrap_err(), Error::PacketFieldInvalid);
    }

    // The payload can continue in another buffer, so only the headers need to be in this one.
    #[test]
    fn deserialize_scion_packet_without_payload() {
        let packet = Packet::deserialize(&EMPTY_PATH_PACKET[..EMPTY_PATH_HDR_LEN]).unwrap();
        assert_eq!(packet.payload_len, 3);
        assert!(packet.payload.is_empty());
        assert!(std::ptr::eq(packet.payload.as_ptr(), EMPTY_PATH_PACKET[EMPTY_PATH_HDR_LEN..].as_ptr()));
    }

    #[test]
    fn deserialize_scion_packet_truncated_path() {
        let mut buf = [0u8; EMPTY_PATH_HDR_LEN + 4];
        buf[..EMPTY_PATH_HDR_LEN].copy_from_slice(&EMPTY_PATH_PACKET[..EMPTY_PATH_HDR_LEN]);
        buf[5] = ((EMPTY_PATH_HDR_LEN + 4) / 4) as u8;
        buf[8] = PathType::Scion as u8;
        assert_eq!(Packet::deserialize(&buf[..EMPTY_PATH_HDR_LEN + 2]).unwrap_err(), Error::NotEnoughData);
    }

    // Only version 0 of the SCION header is defined.
    #[test]
    fn deserialize_scion_packet_unknown_version() {
        let mut buf = EMPTY_PATH_PACKET;
        buf[0] |= 0x10;
        assert_eq!(Packet::deserialize(&buf).unwrap_err(), Error::PacketFieldInvalid);
    }
}

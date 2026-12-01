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

//! The UDP header and payload carried inside a SCION packet.

use crate::error::{Error, Result};

pub const UDP_HDR_LEN: usize = 8;

/// The header of a UDP datagram that is sent via SCION. The data is not part of it: serializing writes only the
/// header, the data is sent from where it is, and deserializing points [`Udp::data`] into the buffer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Udp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    /// The length of the data, as the header announces it.
    pub data_length: u16,
    /// The data that is in the deserialized buffer. It can be shorter than `data_length` if the datagram continues
    /// in another buffer. Not used by [`Udp::serialize`].
    pub data: &'a [u8],
}

impl Udp<'_> {
    /// The number of bytes of the serialized datagram, with its data.
    pub fn len(&self) -> usize {
        UDP_HDR_LEN + usize::from(self.data_length)
    }

    pub fn is_empty(&self) -> bool {
        self.data_length == 0
    }

    /// Serializes the header of the datagram into `buf` and returns the number of bytes written. The length in the
    /// header includes the data, which follows the header.
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize> {
        if self.len() > usize::from(u16::MAX) {
            return Err(Error::MsgTooLarge);
        }
        if buf.len() < UDP_HDR_LEN {
            return Err(Error::BufTooSmall);
        }

        buf[0..2].copy_from_slice(&self.src_port.to_be_bytes());
        buf[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
        buf[4..6].copy_from_slice(&(self.len() as u16).to_be_bytes());
        // The socket sets the checksum, which covers the SCION header and the data
        buf[6..8].copy_from_slice(&0u16.to_be_bytes());
        Ok(UDP_HDR_LEN)
    }
}

impl<'a> Udp<'a> {
    /// Deserializes a datagram. The data length comes from the length field; the data points into the buffer, as
    /// much of it as the buffer holds (it can continue in another buffer). Bytes after it are ignored.
    pub fn deserialize(buf: &'a [u8]) -> Result<Udp<'a>> {
        if buf.len() < UDP_HDR_LEN {
            // incomplete header
            return Err(Error::NotEnoughData);
        }
        let src_port = u16::from_be_bytes([buf[0], buf[1]]);
        let dst_port = u16::from_be_bytes([buf[2], buf[3]]);
        let udp_len = usize::from(u16::from_be_bytes([buf[4], buf[5]]));

        if udp_len < UDP_HDR_LEN {
            // declared length shorter than the header itself
            return Err(Error::PacketFieldInvalid);
        }
        let data_length = (udp_len - UDP_HDR_LEN) as u16;
        let end = udp_len.min(buf.len());
        Ok(Udp { src_port, dst_port, data_length, data: &buf[UDP_HDR_LEN..end] })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: [u8; 8] = [0x7a, 0x69, 0x79, 0x18, 0x00, 0x08, 0x00, 0x00];
    const WITH_DATA: [u8; 13] = [0x7a, 0x69, 0x79, 0x18, 0x00, 0x0d, 0x00, 0x00, b'h', b'e', b'l', b'l', b'o'];

    fn udp(src_port: u16, dst_port: u16, data_length: u16) -> Udp<'static> {
        Udp { src_port, dst_port, data_length, data: &[] }
    }

    #[test]
    fn test_serialize_udp() {
        let mut buf = [0u8; 8];
        assert_eq!(udp(31337, 31000, 0).serialize(&mut buf), Ok(UDP_HDR_LEN));
        assert_eq!(buf, HEADER);
    }

    #[test]
    fn test_deserialize_udp() {
        let udp = Udp::deserialize(&HEADER).unwrap();
        assert_eq!(udp.src_port, 31337);
        assert_eq!(udp.dst_port, 31000);
        assert_eq!(udp.data_length, 0);
        assert!(udp.data.is_empty());
    }

    #[test]
    fn test_serialize_udp_with_data() {
        let mut buf = [0u8; 13];
        assert_eq!(udp(31337, 31000, 5).serialize(&mut buf), Ok(UDP_HDR_LEN));
        // Only the header is serialized, its length includes the data
        assert_eq!(buf, [0x7a, 0x69, 0x79, 0x18, 0x00, 0x0d, 0x00, 0x00, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn test_serialize_udp_buffer_too_small() {
        let mut buf = [0u8; UDP_HDR_LEN - 1];
        assert_eq!(udp(1, 2, 5).serialize(&mut buf), Err(Error::BufTooSmall));
    }

    #[test]
    fn test_serialize_udp_message_too_large() {
        // The 8 byte header plus the payload no longer fits the 16 bit length field.
        let mut buf = [0u8; 8];
        assert_eq!(udp(1, 2, u16::MAX - 7).serialize(&mut buf), Err(Error::MsgTooLarge));
    }

    #[test]
    fn test_deserialize_udp_with_data() {
        let udp = Udp::deserialize(&WITH_DATA).unwrap();
        assert_eq!(udp.src_port, 31337);
        assert_eq!(udp.dst_port, 31000);
        assert_eq!(udp.data_length, 5);
        assert_eq!(udp.data, b"hello");
        // The data is in the buffer, it is not copied
        assert!(std::ptr::eq(udp.data.as_ptr(), WITH_DATA[UDP_HDR_LEN..].as_ptr()));
    }

    #[test]
    fn test_deserialize_udp_ignores_trailing_bytes() {
        // The payload length comes from the UDP length field, not from the size of the buffer.
        let buf = [0x00, 0x01, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x00, b'a', b'b', b'c', b'd'];
        let udp = Udp::deserialize(&buf).unwrap();
        assert_eq!(udp.data_length, 2);
        assert_eq!(udp.data, b"ab");
    }

    #[test]
    fn test_deserialize_udp_incomplete_header() {
        assert_eq!(Udp::deserialize(&HEADER[..7]), Err(Error::NotEnoughData));
    }

    #[test]
    fn test_deserialize_udp_length_shorter_than_header() {
        let buf = [0x7a, 0x69, 0x79, 0x18, 0x00, 0x04, 0x00, 0x00];
        assert_eq!(Udp::deserialize(&buf), Err(Error::PacketFieldInvalid));
    }

    // The data can continue in another buffer, so only the header needs to be in this one.
    #[test]
    fn test_deserialize_udp_without_data() {
        let udp = Udp::deserialize(&WITH_DATA[..UDP_HDR_LEN]).unwrap();
        assert_eq!(udp.data_length, 5);
        assert!(udp.data.is_empty());
    }
}

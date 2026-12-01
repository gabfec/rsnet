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

//! The checksum of a SCION upper-layer message, such as a UDP datagram or an SCMP message: the internet checksum
//! (RFC 1071) over a pseudo-header of the SCION header and the message, see
//! <https://docs.scion.org/en/latest/protocols/scion-header.html#pseudo-header-for-upper-layer-checksum>.
//!
//! The message can be added in parts of any length, for example the buffers of a message that is sent.

use std::ops::Deref;

use crate::data_plane::packet::Packet;

/// The checksum of an upper-layer message, while its parts are added.
#[derive(Clone, Copy, Debug, Default)]
pub struct Checksum {
    /// The sum of the 16-bit words, not folded yet.
    sum: u64,
    /// Whether an odd number of bytes was added, so the next byte is the low byte of a word.
    odd: bool,
}

fn fold(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    sum as u16
}

impl Checksum {
    /// Starts the checksum of an upper-layer message of a packet with the pseudo-header: the ISD-ASes and host
    /// addresses of the packet, the length of the message and its protocol.
    pub fn new(packet: &Packet<'_>, upper_layer_len: u32, protocol: u8) -> Checksum {
        let mut checksum = Checksum::default();

        let mut ias = [0u8; 16];
        ias[..8].copy_from_slice(&packet.dst_ia.0.to_be_bytes());
        ias[8..].copy_from_slice(&packet.src_ia.0.to_be_bytes());
        checksum.add(&ias);

        // Host addresses are 4, 8, 12 or 16 bytes long, so the words stay aligned
        checksum.add(packet.raw_dst_addr());
        checksum.add(packet.raw_src_addr());

        checksum.sum += u64::from(upper_layer_len >> 16) + u64::from(upper_layer_len & 0xffff) + u64::from(protocol);
        checksum
    }

    /// Adds a part of the message to the checksum.
    pub fn add(&mut self, buf: &[u8]) {
        // The sum does not depend on the byte order (RFC 1071, section 2), so the words are added in the byte order
        // of the host, 8 bytes at a time, and the folded sum is converted once. Four independent sums of 32 bytes let
        // the processor add in parallel. The two halves of the 8 bytes are added as 32-bit words, so a sum grows by
        // less than 2^33 per round and cannot overflow (that would take 2^31 rounds, 64 GiB).
        let mut sums = [0u64; 4];
        let mut blocks = buf.chunks_exact(32);
        for block in &mut blocks {
            for (sum, chunk) in sums.iter_mut().zip(block.chunks_exact(8)) {
                let words = u64::from_ne_bytes(chunk.try_into().unwrap());
                *sum += (words & 0xffff_ffff) + (words >> 32);
            }
        }

        let mut sum: u64 = sums.iter().sum();
        let mut chunks = blocks.remainder().chunks_exact(8);
        for chunk in &mut chunks {
            let words = u64::from_ne_bytes(chunk.try_into().unwrap());
            sum += (words & 0xffff_ffff) + (words >> 32);
        }
        let mut words = chunks.remainder().chunks_exact(2);
        for word in &mut words {
            sum += u64::from(u16::from_ne_bytes([word[0], word[1]]));
        }
        if let [last] = words.remainder() {
            // The last byte is the first byte of a word that is padded with 0
            sum += u64::from(u16::from_ne_bytes([*last, 0]));
        }

        let part = u16::from_be(fold(sum));
        // After an odd number of bytes, the bytes of this part are the second bytes of the words where they were the
        // first, which swaps the bytes of its sum
        self.sum += u64::from(if self.odd { part.swap_bytes() } else { part });
        self.odd ^= buf.len() % 2 == 1;
    }

    /// Adds the first `len` bytes of the buffers to the checksum, or all of them if they are shorter.
    pub fn add_iov<B: Deref<Target = [u8]>>(&mut self, bufs: &[B], mut len: usize) {
        for buf in bufs {
            if len == 0 {
                break;
            }
            let part_len = buf.len().min(len);
            self.add(&buf[..part_len]);
            len -= part_len;
        }
    }

    /// The checksum of the message, to be stored in it. Added over a message that contains its checksum, the result
    /// is 0 if the checksum is correct.
    pub fn finish(&self) -> u16 {
        !fold(self.sum)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // The packets were serialized by the slayers package of the Go implementation of SCION (v0.14.0), with
    // checksums, from 2-ff00:0:222 to 1-ff00:0:110 over an empty path.

    // UDP from 198.51.100.7:40000 to 192.0.2.1:30041 with the data "hello", checksum 0xbcf4
    #[rustfmt::skip]
    const UDP_IPV4_PACKET: [u8; 49] = [
        0x00, 0x00, 0x00, 0x01, 0x11, 0x09, 0x00, 0x0d,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
        0x00, 0x00, 0x01, 0x10, 0x00, 0x02, 0xff, 0x00,
        0x00, 0x00, 0x02, 0x22, 0xc0, 0x00, 0x02, 0x01,
        0xc6, 0x33, 0x64, 0x07, 0x9c, 0x40, 0x75, 0x59,
        0x00, 0x0d, 0xbc, 0xf4, 0x68, 0x65, 0x6c, 0x6c,
        0x6f,
    ];

    // UDP from [2001:db8::2]:40000 to [2001:db8::1]:30041 with the data "hello", checksum 0x4dbc
    #[rustfmt::skip]
    const UDP_IPV6_PACKET: [u8; 73] = [
        0x00, 0x00, 0x00, 0x01, 0x11, 0x0f, 0x00, 0x0d,
        0x00, 0x33, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
        0x00, 0x00, 0x01, 0x10, 0x00, 0x02, 0xff, 0x00,
        0x00, 0x00, 0x02, 0x22, 0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x02, 0x9c, 0x40, 0x75, 0x59,
        0x00, 0x0d, 0x4d, 0xbc, 0x68, 0x65, 0x6c, 0x6c,
        0x6f,
    ];

    // SCMP echo request from 198.51.100.7 to 192.0.2.1, identifier 0x1234, sequence number 7 and the data "abc",
    // checksum 0xbb18
    #[rustfmt::skip]
    const SCMP_ECHO_PACKET: [u8; 47] = [
        0x00, 0x00, 0x00, 0x01, 0xca, 0x09, 0x00, 0x0b,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
        0x00, 0x00, 0x01, 0x10, 0x00, 0x02, 0xff, 0x00,
        0x00, 0x00, 0x02, 0x22, 0xc0, 0x00, 0x02, 0x01,
        0xc6, 0x33, 0x64, 0x07, 0x80, 0x00, 0xbb, 0x18,
        0x12, 0x34, 0x00, 0x07, 0x61, 0x62, 0x63,
    ];

    const UDP_CHECKSUM_OFFSET: usize = 6;
    const SCMP_CHECKSUM_OFFSET: usize = 2;

    /// Adds the message of a packet with its checksum to the checksum, as a receiver does. The result is 0 if the
    /// checksum is correct.
    pub(crate) fn verify(buf: &[u8]) -> u16 {
        let packet = Packet::deserialize(buf).unwrap();
        let mut checksum = Checksum::new(&packet, u32::from(packet.payload_len), packet.next_hdr);
        checksum.add(&packet.payload[..usize::from(packet.payload_len)]);
        checksum.finish()
    }

    /// Computes the checksum of the message of a packet with its checksum field set to 0, as a sender does.
    fn assert_checksum(buf: &[u8], checksum_offset: usize, expected: u16) {
        let packet = Packet::deserialize(buf).unwrap();
        assert_eq!(buf.len(), packet.len());

        let mut message = packet.payload.to_vec();
        message[checksum_offset..checksum_offset + 2].fill(0);

        let mut checksum = Checksum::new(&packet, u32::from(packet.payload_len), packet.next_hdr);
        checksum.add(&message);
        assert_eq!(checksum.finish(), expected);
    }

    #[test]
    fn checksum_udp_ipv4() {
        assert_checksum(&UDP_IPV4_PACKET, UDP_CHECKSUM_OFFSET, 0xbcf4);
    }

    #[test]
    fn checksum_udp_ipv6() {
        assert_checksum(&UDP_IPV6_PACKET, UDP_CHECKSUM_OFFSET, 0x4dbc);
    }

    #[test]
    fn checksum_scmp() {
        assert_checksum(&SCMP_ECHO_PACKET, SCMP_CHECKSUM_OFFSET, 0xbb18);
    }

    #[test]
    fn checksum_verifies_correct_messages() {
        assert_eq!(verify(&UDP_IPV4_PACKET), 0);
        assert_eq!(verify(&UDP_IPV6_PACKET), 0);
        assert_eq!(verify(&SCMP_ECHO_PACKET), 0);
    }

    // The checksum covers the pseudo-header, so a change of an address is detected as well as a change of the
    // message.
    #[test]
    fn checksum_detects_changes() {
        let offsets = [
            12,                        // destination ISD-AS
            20,                        // source ISD-AS
            28,                        // destination host
            32,                        // source host
            36,                        // UDP source port
            UDP_IPV4_PACKET.len() - 1, // last byte of the data
        ];
        for offset in offsets {
            let mut buf = UDP_IPV4_PACKET;
            buf[offset] ^= 0x01;
            assert_ne!(verify(&buf), 0, "offset {offset}");
        }
    }

    // Parts of odd lengths continue the words where the part before them ended.
    #[test]
    fn checksum_in_parts() {
        let packet = Packet::deserialize(&UDP_IPV6_PACKET).unwrap();
        let message = packet.payload;
        let parts = [&message[..1], &message[1..1], &message[1..5], &message[5..8], &message[8..13]];

        let mut checksum = Checksum::new(&packet, u32::from(packet.payload_len), packet.next_hdr);
        checksum.add_iov(&parts, usize::from(packet.payload_len));
        assert_eq!(checksum.finish(), 0);
    }

    // Only the first len bytes of the buffers are added.
    #[test]
    fn checksum_iov_stops_at_length() {
        let packet = Packet::deserialize(&UDP_IPV4_PACKET).unwrap();
        let mut message = [0xffu8; 32];
        message[..packet.payload.len()].copy_from_slice(packet.payload);

        let mut checksum = Checksum::new(&packet, u32::from(packet.payload_len), packet.next_hdr);
        checksum.add_iov(&[&message[..]], usize::from(packet.payload_len));
        assert_eq!(checksum.finish(), 0);
    }

    // A long part is added 32 bytes at a time, which gives the same sum as adding it byte by byte.
    #[test]
    fn checksum_long_part() {
        let packet = Packet::deserialize(&UDP_IPV4_PACKET).unwrap();
        let message: Vec<u8> = (0..1401u32).map(|i| (i * 167 + 13) as u8).collect();
        for len in [31, 32, 33, 64, 1400, 1401] {
            let mut whole = Checksum::new(&packet, len as u32, packet.next_hdr);
            whole.add(&message[..len]);
            let mut bytes = Checksum::new(&packet, len as u32, packet.next_hdr);
            for byte in message[..len].chunks(1) {
                bytes.add(byte);
            }
            assert_eq!(whole.finish(), bytes.finish(), "length {len}");
        }

        let ones = [0xffu8; 1400];
        let mut checksum = Checksum::default();
        checksum.add(&ones);
        assert_eq!(checksum.finish(), 0);
    }
}

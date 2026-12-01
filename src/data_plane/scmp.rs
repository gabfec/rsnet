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

//! SCION Control Message Protocol (SCMP) messages.
//!
//! See <https://docs.scion.org/en/latest/protocols/scmp.html>.

use std::ffi::CStr;
use std::fmt;

use crate::common::path_collection::PathCollection;
use crate::data_plane::path::Path;
use crate::error::{Error, Result};
use crate::ia::Ia;

/// The type, code and checksum that every SCMP message starts with.
pub const SCMP_HDR_LEN: usize = 4;
pub const SCMP_ECHO_HDR_LEN: usize = SCMP_HDR_LEN + 4;
pub const SCMP_TRACEROUTE_LEN: usize = 24;
/// The size of a buffer that is large enough for the string of any SCMP error message.
pub const SCMP_ERROR_STRLEN: usize = 128;

/// An SCMP message type. Types below 128 are error messages, types from 128 on are informational messages. A type
/// that the specification does not define is representable, too.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScmpType(pub u8);

impl ScmpType {
    pub const DESTINATION_UNREACHABLE: ScmpType = ScmpType(1);
    pub const PACKET_TOO_BIG: ScmpType = ScmpType(2);
    pub const PARAMETER_PROBLEM: ScmpType = ScmpType(4);
    pub const EXTERNAL_INTERFACE_DOWN: ScmpType = ScmpType(5);
    pub const INTERNAL_CONNECTIVITY_DOWN: ScmpType = ScmpType(6);
    pub const ECHO_REQUEST: ScmpType = ScmpType(128);
    pub const ECHO_REPLY: ScmpType = ScmpType(129);
    pub const TRACEROUTE_REQUEST: ScmpType = ScmpType(130);
    pub const TRACEROUTE_REPLY: ScmpType = ScmpType(131);

    /// A human-readable name, "unknown" if the type is not defined by the specification.
    pub fn name_cstr(self) -> &'static CStr {
        match self {
            Self::DESTINATION_UNREACHABLE => c"destination unreachable",
            Self::PACKET_TOO_BIG => c"packet too big",
            Self::PARAMETER_PROBLEM => c"parameter problem",
            Self::EXTERNAL_INTERFACE_DOWN => c"external interface down",
            Self::INTERNAL_CONNECTIVITY_DOWN => c"internal connectivity down",
            Self::ECHO_REQUEST => c"echo request",
            Self::ECHO_REPLY => c"echo reply",
            Self::TRACEROUTE_REQUEST => c"traceroute request",
            Self::TRACEROUTE_REPLY => c"traceroute reply",
            _ => c"unknown",
        }
    }

    pub fn name(self) -> &'static str {
        self.name_cstr().to_str().unwrap_or("unknown")
    }

    /// A human-readable description of a code of the type: "none" for code 0 of a type without codes, "unknown" if
    /// the code is not defined by the specification for the type.
    pub fn code_cstr(self, code: u8) -> &'static CStr {
        match self {
            Self::DESTINATION_UNREACHABLE => destination_unreachable_code_str(code),
            Self::PARAMETER_PROBLEM => parameter_problem_code_str(code),
            Self::PACKET_TOO_BIG
            | Self::EXTERNAL_INTERFACE_DOWN
            | Self::INTERNAL_CONNECTIVITY_DOWN
            | Self::ECHO_REQUEST
            | Self::ECHO_REPLY
            | Self::TRACEROUTE_REQUEST
            | Self::TRACEROUTE_REPLY => {
                if code == 0 {
                    c"none"
                } else {
                    c"unknown"
                }
            }
            _ => c"unknown",
        }
    }

    pub fn code_str(self, code: u8) -> &'static str {
        self.code_cstr(code).to_str().unwrap_or("unknown")
    }

    /// Whether the type is an error message type.
    pub fn is_error(self) -> bool {
        self.0 >> 7 == 0
    }
}

fn destination_unreachable_code_str(code: u8) -> &'static CStr {
    match code {
        0 => c"no route to destination",
        1 => c"communication administratively denied",
        2 => c"beyond scope of source address",
        3 => c"address unreachable",
        4 => c"port unreachable",
        5 => c"source address failed ingress/egress policy",
        6 => c"reject route to destination",
        _ => c"unknown",
    }
}

fn parameter_problem_code_str(code: u8) -> &'static CStr {
    match code {
        0 => c"erroneous header field",
        1 => c"unknown next header type",
        16 => c"invalid common header",
        17 => c"unknown SCION version",
        18 => c"flow ID required",
        19 => c"invalid packet size",
        20 => c"unknown path type",
        21 => c"unknown address format",
        32 => c"invalid address header",
        33 => c"invalid source address",
        34 => c"invalid destination address",
        35 => c"non-local delivery",
        48 => c"invalid path",
        49 => c"unknown hop field ingress interface",
        50 => c"unknown hop field egress interface",
        51 => c"invalid hop field MAC",
        52 => c"path expired",
        53 => c"invalid segment change",
        64 => c"invalid extension header",
        65 => c"unknown hop-by-hop option",
        66 => c"unknown end-to-end option",
        _ => c"unknown",
    }
}

/// The type of a serialized SCMP message, 0 if the buffer is too short.
pub fn get_type(buf: &[u8]) -> ScmpType {
    ScmpType(buf.first().copied().unwrap_or(0))
}

/// The code of a serialized SCMP message, 0 if the buffer is too short.
pub fn get_code(buf: &[u8]) -> u8 {
    buf.get(1).copied().unwrap_or(0)
}

/// Whether a serialized SCMP message is an error message.
pub fn is_error(buf: &[u8]) -> bool {
    get_type(buf).is_error()
}

// ---------------------------------------------------------------------------------------------------------------
// Echo messages

/// An SCMP echo message. The data is not copied, it points into the deserialized buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScmpEcho<'a> {
    pub kind: ScmpType,
    pub id: u16,
    pub seqno: u16,
    pub data: &'a [u8],
}

impl<'a> ScmpEcho<'a> {
    /// The number of bytes of the serialized message.
    pub fn len(&self) -> usize {
        SCMP_ECHO_HDR_LEN + self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn serialize(&self, buf: &mut [u8]) -> Result<()> {
        if buf.len() < self.len() {
            return Err(Error::BufTooSmall);
        }
        buf[0] = self.kind.0;
        buf[1] = 0;
        buf[2..4].copy_from_slice(&0u16.to_be_bytes()); // The socket sets the checksum, which covers the SCION header
        buf[4..6].copy_from_slice(&self.id.to_be_bytes());
        buf[6..8].copy_from_slice(&self.seqno.to_be_bytes());
        buf[SCMP_ECHO_HDR_LEN..self.len()].copy_from_slice(self.data);
        Ok(())
    }

    /// Deserializes a message. The data points into the buffer.
    pub fn deserialize(buf: &'a [u8]) -> Result<ScmpEcho<'a>> {
        if buf.len() < SCMP_ECHO_HDR_LEN {
            return Err(Error::BufTooSmall);
        }
        let kind = get_type(buf);
        if kind != ScmpType::ECHO_REQUEST && kind != ScmpType::ECHO_REPLY {
            return Err(Error::PacketFieldInvalid);
        }
        if buf[1] != 0 {
            return Err(Error::ScmpCodeInvalid);
        }
        Ok(ScmpEcho {
            kind,
            id: u16::from_be_bytes([buf[4], buf[5]]),
            seqno: u16::from_be_bytes([buf[6], buf[7]]),
            data: &buf[SCMP_ECHO_HDR_LEN..],
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Traceroute messages

/// An SCMP traceroute message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScmpTraceroute {
    pub kind: ScmpType,
    pub id: u16,
    pub seqno: u16,
    /// The ISD-AS of the router that answered, 0 in a request.
    pub ia: Ia,
    /// The interface of the router that answered, 0 in a request.
    pub interface: u64,
}

impl ScmpTraceroute {
    pub fn serialize(&self, buf: &mut [u8]) -> Result<()> {
        if buf.len() < SCMP_TRACEROUTE_LEN {
            return Err(Error::BufTooSmall);
        }
        buf[0] = self.kind.0;
        buf[1] = 0;
        buf[2..4].copy_from_slice(&0u16.to_be_bytes()); // The socket sets the checksum, which covers the SCION header
        buf[4..6].copy_from_slice(&self.id.to_be_bytes());
        buf[6..8].copy_from_slice(&self.seqno.to_be_bytes());
        buf[8..16].copy_from_slice(&self.ia.0.to_be_bytes());
        buf[16..24].copy_from_slice(&self.interface.to_be_bytes());
        Ok(())
    }

    pub fn deserialize(buf: &[u8]) -> Result<ScmpTraceroute> {
        if buf.len() < SCMP_TRACEROUTE_LEN {
            return Err(Error::BufTooSmall);
        }
        let kind = ScmpType(buf[0]);
        if kind != ScmpType::TRACEROUTE_REQUEST && kind != ScmpType::TRACEROUTE_REPLY {
            return Err(Error::PacketFieldInvalid);
        }
        if buf[1] != 0 {
            return Err(Error::ScmpCodeInvalid);
        }
        Ok(ScmpTraceroute {
            kind,
            id: u16::from_be_bytes([buf[4], buf[5]]),
            seqno: u16::from_be_bytes([buf[6], buf[7]]),
            ia: Ia(u64::from_be_bytes(buf[8..16].try_into().unwrap())),
            interface: u64::from_be_bytes(buf[16..24].try_into().unwrap()),
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Error messages

/// The type specific information of an SCMP error message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScmpErrorInfo {
    /// No information (destination unreachable).
    #[default]
    None,
    PacketTooBig { mtu: u16 },
    ParameterProblem { pointer: u16 },
    ExternalInterfaceDown { ia: Ia, interface: u64 },
    InternalConnectivityDown { ia: Ia, ingress_interface: u64, egress_interface: u64 },
}

/// An SCMP error message. Which variant of `info` is used depends on `kind`: when serializing, information that
/// does not match the type is treated as zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScmpError<'a> {
    pub kind: ScmpType,
    pub code: u8,
    pub info: ScmpErrorInfo,
    /// As much of the offending packet as fit into the message. It is not copied, it points into the deserialized
    /// buffer.
    pub packet: &'a [u8],
}

// The size of the type specific information that follows the SCMP header, None for a type that is not an error.
fn error_info_len(kind: ScmpType) -> Option<usize> {
    match kind {
        ScmpType::DESTINATION_UNREACHABLE | ScmpType::PACKET_TOO_BIG | ScmpType::PARAMETER_PROBLEM => Some(4),
        // ISD-AS and interface
        ScmpType::EXTERNAL_INTERFACE_DOWN => Some(16),
        // ISD-AS, ingress interface and egress interface
        ScmpType::INTERNAL_CONNECTIVITY_DOWN => Some(24),
        _ => None,
    }
}

impl<'a> ScmpError<'a> {
    /// The number of bytes of the serialized message, 0 if the type is not a known SCMP error type.
    pub fn len(&self) -> usize {
        match error_info_len(self.kind) {
            Some(info_len) => SCMP_HDR_LEN + info_len + self.packet.len(),
            None => 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Serializes the message. The checksum is not set.
    pub fn serialize(&self, buf: &mut [u8]) -> Result<()> {
        let info_len = error_info_len(self.kind).ok_or(Error::PacketFieldInvalid)?;
        let len = self.len();
        if buf.len() < len {
            return Err(Error::BufTooSmall);
        }

        buf[0] = self.kind.0;
        buf[1] = self.code;
        buf[2..4].copy_from_slice(&0u16.to_be_bytes()); // The socket sets the checksum, which covers the SCION header

        let info = &mut buf[SCMP_HDR_LEN..SCMP_HDR_LEN + info_len];
        info.fill(0);
        match (self.kind, self.info) {
            (ScmpType::PACKET_TOO_BIG, ScmpErrorInfo::PacketTooBig { mtu }) => {
                info[2..4].copy_from_slice(&mtu.to_be_bytes());
            }
            (ScmpType::PARAMETER_PROBLEM, ScmpErrorInfo::ParameterProblem { pointer }) => {
                info[2..4].copy_from_slice(&pointer.to_be_bytes());
            }
            (ScmpType::EXTERNAL_INTERFACE_DOWN, ScmpErrorInfo::ExternalInterfaceDown { ia, interface }) => {
                info[0..8].copy_from_slice(&ia.0.to_be_bytes());
                info[8..16].copy_from_slice(&interface.to_be_bytes());
            }
            (
                ScmpType::INTERNAL_CONNECTIVITY_DOWN,
                ScmpErrorInfo::InternalConnectivityDown { ia, ingress_interface, egress_interface },
            ) => {
                info[0..8].copy_from_slice(&ia.0.to_be_bytes());
                info[8..16].copy_from_slice(&ingress_interface.to_be_bytes());
                info[16..24].copy_from_slice(&egress_interface.to_be_bytes());
            }
            _ => {}
        }

        buf[SCMP_HDR_LEN + info_len..len].copy_from_slice(self.packet);
        Ok(())
    }

    /// Deserializes a message. The code and the checksum are not validated. The quoted packet points into the buffer.
    pub fn deserialize(buf: &'a [u8]) -> Result<ScmpError<'a>> {
        if buf.len() < SCMP_HDR_LEN {
            return Err(Error::BufTooSmall);
        }
        let kind = ScmpType(buf[0]);
        let info_len = error_info_len(kind).ok_or(Error::PacketFieldInvalid)?;
        let header_len = SCMP_HDR_LEN + info_len;
        if buf.len() < header_len {
            return Err(Error::BufTooSmall);
        }
        let packet_length = buf.len() - header_len;
        if packet_length > usize::from(u16::MAX) {
            return Err(Error::MsgTooLarge);
        }

        let info = &buf[SCMP_HDR_LEN..header_len];
        let be64 = |o: usize| u64::from_be_bytes(info[o..o + 8].try_into().unwrap());
        let be16 = |o: usize| u16::from_be_bytes([info[o], info[o + 1]]);
        let info = match kind {
            ScmpType::PACKET_TOO_BIG => ScmpErrorInfo::PacketTooBig { mtu: be16(2) },
            ScmpType::PARAMETER_PROBLEM => ScmpErrorInfo::ParameterProblem { pointer: be16(2) },
            ScmpType::EXTERNAL_INTERFACE_DOWN => {
                ScmpErrorInfo::ExternalInterfaceDown { ia: Ia(be64(0)), interface: be64(8) }
            }
            ScmpType::INTERNAL_CONNECTIVITY_DOWN => ScmpErrorInfo::InternalConnectivityDown {
                ia: Ia(be64(0)),
                ingress_interface: be64(8),
                egress_interface: be64(16),
            },
            _ => ScmpErrorInfo::None,
        };

        Ok(ScmpError { kind, code: buf[1], info, packet: &buf[header_len..] })
    }
}

impl fmt::Display for ScmpError<'_> {
    /// For example "SCMP error: destination unreachable (port unreachable)".
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SCMP error: {}", self.kind.name())?;
        let code = self.kind.code_str(self.code);
        if code != "none" {
            write!(f, " ({code})")?;
        }
        match (self.kind, self.info) {
            (ScmpType::PACKET_TOO_BIG, ScmpErrorInfo::PacketTooBig { mtu }) => write!(f, ", MTU {mtu}"),
            (ScmpType::PARAMETER_PROBLEM, ScmpErrorInfo::ParameterProblem { pointer }) => {
                write!(f, ", pointer {pointer}")
            }
            (ScmpType::EXTERNAL_INTERFACE_DOWN, ScmpErrorInfo::ExternalInterfaceDown { ia, interface }) => {
                write!(f, ", {ia} interface {interface}")
            }
            (
                ScmpType::INTERNAL_CONNECTIVITY_DOWN,
                ScmpErrorInfo::InternalConnectivityDown { ia, ingress_interface, egress_interface },
            ) => write!(f, ", {ia} interfaces {ingress_interface}>{egress_interface}"),
            // The other types carry no further information.
            _ => Ok(()),
        }
    }
}

/// A function that handles a received SCMP error message.
pub type ScmpErrorHandler = Box<dyn FnMut(&ScmpError<'_>) + Send>;

// ---------------------------------------------------------------------------------------------------------------
// Paths that are affected by errors

/// The monotonic time in nanoseconds, plus one so that it is never 0.
pub(crate) fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: ts is a valid timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64 + 1
}

impl Path {
    /// Checks if an SCMP error affects the path. An external interface error affects the paths that use the
    /// interface. An internal connectivity error affects the paths that pass through the AS between the two
    /// interfaces.
    pub fn is_affected_by_scmp_error(&self, error: &ScmpError<'_>) -> bool {
        let Some(meta) = &self.metadata else {
            return false;
        };
        match (error.kind, error.info) {
            (ScmpType::EXTERNAL_INTERFACE_DOWN, ScmpErrorInfo::ExternalInterfaceDown { ia, interface }) => {
                meta.interfaces.iter().any(|i| i.ia == ia && i.id == interface)
            }
            (
                ScmpType::INTERNAL_CONNECTIVITY_DOWN,
                ScmpErrorInfo::InternalConnectivityDown { ia, ingress_interface: one, egress_interface: other },
            ) => meta.interfaces.windows(2).any(|w| {
                // The path enters the AS on one of the interfaces and leaves it on the other one.
                w[0].ia == ia
                    && w[1].ia == ia
                    && ((w[0].id == one && w[1].id == other) || (w[0].id == other && w[1].id == one))
            }),
            _ => false,
        }
    }
}

impl PathCollection {
    /// Marks the paths that an SCMP error affects as down. A path that is down keeps the time of its first mark.
    pub fn mark_down(&mut self, error: &ScmpError<'_>) {
        let now = monotonic_ns();
        for path in self.iter_mut() {
            if path.down_since == 0 && path.is_affected_by_scmp_error(error) {
                path.down_since = now;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error_cases() -> Vec<(ScmpError<'static>, Vec<u8>)> {
        let quoted: &'static [u8] = &[0xaa, 0xbb, 0xcc];
        vec![
            // Destination unreachable, port unreachable, with a quoted packet
            (
                ScmpError {
                    kind: ScmpType::DESTINATION_UNREACHABLE,
                    code: 4,
                    info: ScmpErrorInfo::None,
                    packet: quoted,
                },
                vec![0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc],
            ),
            // Packet too big, MTU 1400
            (
                ScmpError {
                    kind: ScmpType::PACKET_TOO_BIG,
                    code: 0,
                    info: ScmpErrorInfo::PacketTooBig { mtu: 1400 },
                    packet: &[],
                },
                vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x78],
            ),
            // Parameter problem, invalid hop field MAC, pointing to byte 258
            (
                ScmpError {
                    kind: ScmpType::PARAMETER_PROBLEM,
                    code: 51,
                    info: ScmpErrorInfo::ParameterProblem { pointer: 258 },
                    packet: &[],
                },
                vec![0x04, 0x33, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02],
            ),
            // External interface down, interface 42 of 1-ff00:0:111
            (
                ScmpError {
                    kind: ScmpType::EXTERNAL_INTERFACE_DOWN,
                    code: 0,
                    info: ScmpErrorInfo::ExternalInterfaceDown { ia: Ia(0x1ff0000000111), interface: 42 },
                    packet: &[],
                },
                vec![
                    0x05, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x11, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x2a,
                ],
            ),
            // Internal connectivity down, interface 1 to interface 2 of 1-ff00:0:111
            (
                ScmpError {
                    kind: ScmpType::INTERNAL_CONNECTIVITY_DOWN,
                    code: 0,
                    info: ScmpErrorInfo::InternalConnectivityDown {
                        ia: Ia(0x1ff0000000111),
                        ingress_interface: 1,
                        egress_interface: 2,
                    },
                    packet: &[],
                },
                vec![
                    0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x11, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
                ],
            ),
        ]
    }

    #[test]
    fn test_serialize_scmp_echo() {
        let data = vec![0x18, 0x09, 0x58, 0x68, 0x86, 0x08, 0xb1, 0x10];
        let echo = ScmpEcho { kind: ScmpType(128), id: 65534, seqno: 1, data: &data };
        let mut buf = [0u8; 16];
        assert_eq!(echo.serialize(&mut buf), Ok(()));
        // Once checksum is implemented, bytes 2 and 3 are 0x94, 0xf1.
        assert_eq!(
            buf,
            [0x80, 0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x01, 0x18, 0x09, 0x58, 0x68, 0x86, 0x08, 0xb1, 0x10]
        );
    }

    #[test]
    fn test_serialize_scmp_echo_buffer_too_small() {
        let echo = ScmpEcho { kind: ScmpType::ECHO_REQUEST, id: 1, seqno: 2, data: &[1, 2, 3, 4] };
        let mut buf = [0u8; 11];
        assert_eq!(echo.serialize(&mut buf), Err(Error::BufTooSmall));
    }

    #[test]
    fn test_deserialize_scmp_echo() {
        let buf = [0x80, 0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x01, 0x18, 0x09, 0x58];
        let echo = ScmpEcho::deserialize(&buf).unwrap();
        assert_eq!(echo.kind, ScmpType::ECHO_REQUEST);
        assert_eq!(echo.id, 65534);
        assert_eq!(echo.seqno, 1);
        assert_eq!(echo.data, &buf[8..]);
        // The data is not copied
        assert!(std::ptr::eq(echo.data.as_ptr(), buf[8..].as_ptr()));
    }

    #[test]
    fn test_deserialize_scmp_echo_reply_without_data() {
        let buf = [0x81, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09];
        let echo = ScmpEcho::deserialize(&buf).unwrap();
        assert_eq!(echo.kind, ScmpType::ECHO_REPLY);
        assert_eq!(echo.id, 7);
        assert_eq!(echo.seqno, 9);
        assert!(echo.data.is_empty());
    }

    #[test]
    fn test_deserialize_scmp_echo_buffer_too_small() {
        let buf = [0x80, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00];
        assert_eq!(ScmpEcho::deserialize(&buf), Err(Error::BufTooSmall));
    }

    #[test]
    fn test_deserialize_scmp_echo_invalid_type() {
        // Type 1 is "destination unreachable", not an echo message.
        let buf = [0x01, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09];
        assert_eq!(ScmpEcho::deserialize(&buf), Err(Error::PacketFieldInvalid));
    }

    #[test]
    fn test_deserialize_scmp_echo_invalid_code() {
        let buf = [0x80, 0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09];
        assert_eq!(ScmpEcho::deserialize(&buf), Err(Error::ScmpCodeInvalid));
    }

    #[test]
    fn test_scmp_type_code_and_error() {
        // Destination unreachable (type 1), code 2.
        let error = [0x01, 0x02];
        assert_eq!(get_type(&error), ScmpType(1));
        assert_eq!(get_code(&error), 2);
        assert!(is_error(&error));

        // Echo request (type 128) is an informational message.
        let echo = [0x80, 0x00];
        assert_eq!(get_type(&echo), ScmpType(128));
        assert_eq!(get_code(&echo), 0);
        assert!(!is_error(&echo));
    }

    #[test]
    fn test_scmp_type_and_code_of_short_buffer() {
        let buf = [0x80];
        assert_eq!(get_type(&buf), ScmpType(128));
        assert_eq!(get_code(&buf), 0);
        assert_eq!(get_type(&buf[..0]), ScmpType(0));
    }

    #[test]
    fn test_serialize_scmp_error() {
        for (error, bytes) in error_cases() {
            assert_eq!(error.len(), bytes.len());
            let mut buf = [0u8; 64];
            assert_eq!(error.serialize(&mut buf), Ok(()));
            assert_eq!(&buf[..bytes.len()], &bytes[..]);
        }
    }

    #[test]
    fn test_deserialize_scmp_error() {
        for (error, bytes) in error_cases() {
            let deserialized = ScmpError::deserialize(&bytes).unwrap();
            assert_eq!(deserialized, error);
            // The quoted packet is at the end of the message, it is not copied
            assert!(std::ptr::eq(deserialized.packet.as_ptr(), bytes[bytes.len() - error.packet.len()..].as_ptr()));
        }
    }

    #[test]
    fn test_serialize_scmp_error_buffer_too_small() {
        for (error, bytes) in error_cases() {
            let mut buf = [0u8; 64];
            assert_eq!(error.serialize(&mut buf[..bytes.len() - 1]), Err(Error::BufTooSmall));
        }
    }

    #[test]
    fn test_scmp_error_unknown_type() {
        let mut error =
            ScmpError { kind: ScmpType(3), code: 0, info: ScmpErrorInfo::None, packet: &[] };
        let mut buf = [0u8; 64];
        assert_eq!(error.len(), 0);
        assert_eq!(error.serialize(&mut buf), Err(Error::PacketFieldInvalid));

        // An informational message is not an error either.
        error.kind = ScmpType::ECHO_REQUEST;
        assert_eq!(error.len(), 0);
        assert_eq!(error.serialize(&mut buf), Err(Error::PacketFieldInvalid));

        // 3 is unassigned, 128 is an informational message and 100 is reserved for private experimentation.
        for t in [0u8, 3, 100, 128] {
            let msg = [t, 0, 0, 0, 0, 0, 0, 0];
            assert_eq!(ScmpError::deserialize(&msg), Err(Error::PacketFieldInvalid));
        }
    }

    #[test]
    fn test_deserialize_scmp_error_too_short() {
        let cases = error_cases();
        // Shorter than the SCMP header.
        assert_eq!(ScmpError::deserialize(&cases[0].1[..3]), Err(Error::BufTooSmall));

        // The type specific information is cut off.
        for (_, bytes) in &cases[1..] {
            assert_eq!(ScmpError::deserialize(&bytes[..bytes.len() - 1]), Err(Error::BufTooSmall));
        }
    }

    #[test]
    fn test_deserialize_scmp_error_does_not_validate_code() {
        // The code is not validated, so codes allocated in the future are still passed on.
        let msg = [0x01, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let error = ScmpError::deserialize(&msg).unwrap();
        assert_eq!(error.code, 99);
        assert!(error.packet.is_empty());
    }

    #[test]
    fn test_scmp_error_str() {
        let ia = Ia(0x0001ff0000000111);
        let e = |kind, code, info| ScmpError { kind, code, info, packet: &[] };
        let cases = [
            (
                e(ScmpType::DESTINATION_UNREACHABLE, 4, ScmpErrorInfo::None),
                "SCMP error: destination unreachable (port unreachable)",
            ),
            (
                e(ScmpType::PACKET_TOO_BIG, 0, ScmpErrorInfo::PacketTooBig { mtu: 1280 }),
                "SCMP error: packet too big, MTU 1280",
            ),
            (
                e(ScmpType::PARAMETER_PROBLEM, 51, ScmpErrorInfo::ParameterProblem { pointer: 12 }),
                "SCMP error: parameter problem (invalid hop field MAC), pointer 12",
            ),
            (
                e(
                    ScmpType::EXTERNAL_INTERFACE_DOWN,
                    0,
                    ScmpErrorInfo::ExternalInterfaceDown { ia, interface: 3 },
                ),
                "SCMP error: external interface down, 1-ff00:0:111 interface 3",
            ),
            (
                e(
                    ScmpType::INTERNAL_CONNECTIVITY_DOWN,
                    0,
                    ScmpErrorInfo::InternalConnectivityDown { ia, ingress_interface: 2, egress_interface: 3 },
                ),
                "SCMP error: internal connectivity down, 1-ff00:0:111 interfaces 2>3",
            ),
            // An unknown type and an unknown code
            (e(ScmpType(3), 9, ScmpErrorInfo::None), "SCMP error: unknown (unknown)"),
        ];
        for (error, expected) in cases {
            let s = error.to_string();
            assert_eq!(s, expected);
            assert!(s.len() < SCMP_ERROR_STRLEN);
        }
    }

    #[test]
    fn test_scmp_type_str() {
        assert_eq!(ScmpType::DESTINATION_UNREACHABLE.name(), "destination unreachable");
        assert_eq!(ScmpType::INTERNAL_CONNECTIVITY_DOWN.name(), "internal connectivity down");
        assert_eq!(ScmpType::ECHO_REPLY.name(), "echo reply");
        assert_eq!(ScmpType(130).name(), "traceroute request");
        assert_eq!(ScmpType(3).name(), "unknown");
        assert_eq!(ScmpType(255).name(), "unknown");
    }

    #[test]
    fn test_scmp_code_str() {
        assert_eq!(ScmpType::DESTINATION_UNREACHABLE.code_str(4), "port unreachable");
        assert_eq!(ScmpType::PARAMETER_PROBLEM.code_str(52), "path expired");
        assert_eq!(ScmpType::PACKET_TOO_BIG.code_str(0), "none");
        assert_eq!(ScmpType::ECHO_REQUEST.code_str(0), "none");
    }

    #[test]
    fn test_scmp_code_str_unknown() {
        assert_eq!(ScmpType::DESTINATION_UNREACHABLE.code_str(7), "unknown");
        assert_eq!(ScmpType::PARAMETER_PROBLEM.code_str(2), "unknown");
        assert_eq!(ScmpType::PACKET_TOO_BIG.code_str(1), "unknown");
        assert_eq!(ScmpType(3).code_str(0), "unknown");
    }

    #[test]
    fn test_serialize_scmp_traceroute_request() {
        let traceroute = ScmpTraceroute {
            kind: ScmpType::TRACEROUTE_REQUEST,
            id: 65534,
            seqno: 1,
            ia: Ia(0),
            interface: 0,
        };
        let mut buf = [0u8; SCMP_TRACEROUTE_LEN];
        assert_eq!(traceroute.serialize(&mut buf), Ok(()));
        let expected = [
            0x82, 0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(buf, expected);
    }

    const REPLY_BYTES: [u8; 24] = [
        0x83, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09, 0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x11, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a,
    ];

    #[test]
    fn test_serialize_scmp_traceroute_reply() {
        let traceroute = ScmpTraceroute {
            kind: ScmpType::TRACEROUTE_REPLY,
            id: 7,
            seqno: 9,
            ia: Ia(0x0001ff0000000111),
            interface: 42,
        };
        let mut buf = [0u8; SCMP_TRACEROUTE_LEN];
        assert_eq!(traceroute.serialize(&mut buf), Ok(()));
        assert_eq!(buf, REPLY_BYTES);
    }

    #[test]
    fn test_serialize_scmp_traceroute_buffer_too_small() {
        let traceroute =
            ScmpTraceroute { kind: ScmpType::TRACEROUTE_REQUEST, id: 1, seqno: 2, ia: Ia(0), interface: 0 };
        let mut buf = [0u8; SCMP_TRACEROUTE_LEN - 1];
        assert_eq!(traceroute.serialize(&mut buf), Err(Error::BufTooSmall));
    }

    #[test]
    fn test_deserialize_scmp_traceroute() {
        let t = ScmpTraceroute::deserialize(&REPLY_BYTES).unwrap();
        assert_eq!(t.kind, ScmpType::TRACEROUTE_REPLY);
        assert_eq!(t.id, 7);
        assert_eq!(t.seqno, 9);
        assert_eq!(t.ia, Ia(0x0001ff0000000111));
        assert_eq!(t.interface, 42);
    }

    #[test]
    fn test_deserialize_scmp_traceroute_round_trip() {
        let input = ScmpTraceroute {
            kind: ScmpType::TRACEROUTE_REQUEST,
            id: 0xabcd,
            seqno: 0x1234,
            ia: Ia(0),
            interface: 0,
        };
        let mut buf = [0u8; SCMP_TRACEROUTE_LEN];
        assert_eq!(input.serialize(&mut buf), Ok(()));
        assert_eq!(ScmpTraceroute::deserialize(&buf), Ok(input));
    }

    #[test]
    fn test_deserialize_scmp_traceroute_buffer_too_small() {
        let mut buf = [0u8; SCMP_TRACEROUTE_LEN - 1];
        buf[0] = 0x82;
        assert_eq!(ScmpTraceroute::deserialize(&buf), Err(Error::BufTooSmall));
    }

    #[test]
    fn test_deserialize_scmp_traceroute_invalid_type() {
        // Type 128 is an echo request, not a traceroute message.
        let mut buf = [0u8; SCMP_TRACEROUTE_LEN];
        buf[0] = 0x80;
        assert_eq!(ScmpTraceroute::deserialize(&buf), Err(Error::PacketFieldInvalid));
    }

    #[test]
    fn test_deserialize_scmp_traceroute_invalid_code() {
        let mut buf = [0u8; SCMP_TRACEROUTE_LEN];
        buf[0] = 0x82;
        buf[1] = 0x01;
        assert_eq!(ScmpTraceroute::deserialize(&buf), Err(Error::ScmpCodeInvalid));
    }

    // test_scmp_error_str_buffer_too_small and test_scmp_error_free_members test the C buffer handling and are in
    // ffi/scmp.rs.
}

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

//! Error codes of the library.
//!
//! The numeric values are part of the C API (`enum scion_error` in `scion.h`) and must not change.

use std::ffi::CStr;
use std::fmt;

/// Possible errors of the library. The discriminants are the C error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum Error {
    /// Something went wrong.
    Generic = -1,
    /// Memory allocation failed.
    MemAllocFail = -2,
    /// No paths to the destination were found.
    NoPaths = -3,
    /// The buffer provided was not large enough.
    BufTooSmall = -4,
    /// Encountered an unsupported address family.
    AddrFamilyUnknown = -5,
    /// Could not send the packet because the maximum SCION header length was exceeded.
    MaxHdrLenExceeded = -6,
    /// The file provided was not found.
    FileNotFound = -7,
    /// The topology is invalid.
    TopologyInvalid = -8,
    /// The provided address has an incompatible address family.
    AddrFamilyMismatch = -9,
    /// The provided network has a different address family than the socket.
    NetworkAddrFamilyMismatch = -10,
    /// The protocol is not supported.
    ProtoUnknown = -11,
    /// The socket is not connected yet.
    NotConnected = -12,
    /// The path destination IA does not match the destination IA.
    DstMismatch = -13,
    /// The provided IA string is invalid.
    InvalidIsdAsStr = -14,
    /// The receive operation is in non-blocking mode and there is nothing to receive.
    WouldBlock = -15,
    /// The provided address is invalid.
    AddrInvalid = -16,
    /// The socket is already bound.
    AlreadyBound = -17,
    /// The flag is not implemented by the library.
    FlagNotImplemented = -18,
    /// The flag is not supported by the OS.
    FlagNotSupported = -19,
    /// Encountered an unexpected error when sending packets.
    SendFail = -20,
    /// Encountered an unexpected error when receiving packets.
    RecvFail = -21,
    /// The address is already in use.
    AddrInUse = -22,
    /// The address is not available.
    AddrNotAvailable = -23,
    /// The socket output queue is already full.
    OutputQueueFull = -24,
    /// The provided socket option is invalid.
    SockOptInvalid = -25,
    /// The provided address buffer is too small.
    AddrBufTooSmall = -26,
    /// The path has expired and needs to be refreshed.
    PathExpired = -27,
    /// The socket is not bound.
    NotBound = -28,
    /// Operation cannot be performed with a networkless socket.
    NetworkUnknown = -29,
    /// The message is too large.
    MsgTooLarge = -30,
    /// The source address of the socket could not automatically be determined.
    SrcAddrUnknown = -31,
    /// The bootstrapping process failed.
    BootstrappingFail = -32,
    /// The socket type is not supported.
    SockTypeUnknown = -33,
    /// The protocol is not compatible with the socket type.
    ProtoIncompatible = -34,
    /// An index is out of range.
    IndexOutOfRange = -35,
    /// There is no timestamp, because no packet has been sent yet.
    NoTimestamp = -36,
    /// The operation is not supported by the platform or the network interface.
    NotSupported = -37,
    /// The operation requires privileges the process does not have.
    PermissionDenied = -38,
    /// The control message is not implemented by the library.
    ControlMsgNotImplemented = -39,
    /// The connection to the control plane (the control service or the endhost API) could not be established.
    ControlServiceConnectFail = -40,
    /// The request to the control plane failed, or the control plane did not answer it.
    ControlServiceRequestFail = -41,
    /// The response of the control plane could not be decoded.
    ControlServiceResponseInvalid = -42,
    /// The control plane answered the request with an error.
    ControlServiceError = -43,
    /// The TLS setup failed, e.g. an invalid CA certificate (QUIC).
    TlsSetupFail = -44,
    /// The QUIC handshake failed, e.g. the server certificate could not be verified or the ALPN did not match.
    QuicHandshakeFail = -45,
    /// The QUIC connection was closed or failed.
    QuicClosed = -46,
    /// The operation timed out.
    Timeout = -47,
    /// A TRC is malformed or breaks a rule of the control-plane PKI.
    TrcInvalid = -48,
    // Internal errors
    NotEnoughData = -201,
    PacketFieldInvalid = -202,
    MetaHdrInvalid = -204,
    PathTypeInvalid = -205,
    ScmpCodeInvalid = -206,
    CertInvalid = -207,
    CertChainUnverified = -208,
    SignatureInvalid = -209,
}

/// The result type of the library.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// The C error code (a negative integer).
    pub const fn code(self) -> i32 {
        self as i32
    }

    /// Converts a C error code to an error. Returns `None` if the code is not known.
    pub fn from_code(code: i32) -> Option<Error> {
        use Error::*;
        const ALL: &[Error] = &[
            Generic,
            MemAllocFail,
            NoPaths,
            BufTooSmall,
            AddrFamilyUnknown,
            MaxHdrLenExceeded,
            FileNotFound,
            TopologyInvalid,
            AddrFamilyMismatch,
            NetworkAddrFamilyMismatch,
            ProtoUnknown,
            NotConnected,
            DstMismatch,
            InvalidIsdAsStr,
            WouldBlock,
            AddrInvalid,
            AlreadyBound,
            FlagNotImplemented,
            FlagNotSupported,
            SendFail,
            RecvFail,
            AddrInUse,
            AddrNotAvailable,
            OutputQueueFull,
            SockOptInvalid,
            AddrBufTooSmall,
            PathExpired,
            NotBound,
            NetworkUnknown,
            MsgTooLarge,
            SrcAddrUnknown,
            BootstrappingFail,
            SockTypeUnknown,
            ProtoIncompatible,
            IndexOutOfRange,
            NoTimestamp,
            NotSupported,
            PermissionDenied,
            ControlMsgNotImplemented,
            ControlServiceConnectFail,
            ControlServiceRequestFail,
            ControlServiceResponseInvalid,
            ControlServiceError,
            TlsSetupFail,
            QuicHandshakeFail,
            QuicClosed,
            Timeout,
            TrcInvalid,
            NotEnoughData,
            PacketFieldInvalid,
            MetaHdrInvalid,
            PathTypeInvalid,
            ScmpCodeInvalid,
            CertInvalid,
            CertChainUnverified,
            SignatureInvalid,
        ];
        ALL.iter().copied().find(|e| e.code() == code)
    }

    /// The description of the error as a C string.
    pub fn message_cstr(self) -> &'static CStr {
        use Error::*;
        match self {
            Generic => c"generic error",
            MemAllocFail => c"memory allocation failed",
            NoPaths => c"no paths",
            BufTooSmall => c"buffer size error",
            NotEnoughData => c"not enough data",
            PacketFieldInvalid => c"invalid packet field",
            AddrFamilyUnknown => c"unknown address family",
            MaxHdrLenExceeded => c"max header length exceeded",
            FileNotFound => c"file not found",
            TopologyInvalid => c"invalid topology",
            AddrFamilyMismatch => c"address family mismatch",
            NetworkAddrFamilyMismatch => c"network address family mismatch",
            ProtoUnknown => c"unknown protocol",
            NotConnected => c"not connected",
            MetaHdrInvalid => c"invalid meta header",
            DstMismatch => c"destination IA mismatch",
            InvalidIsdAsStr => c"invalid ISD AS string",
            PathTypeInvalid => c"invalid path type",
            WouldBlock => c"would block",
            AddrInvalid => c"invalid address",
            AlreadyBound => c"socket already bound",
            FlagNotImplemented => c"flag not implemented",
            FlagNotSupported => c"flag not supported",
            SendFail => c"send error",
            RecvFail => c"receive error",
            AddrInUse => c"address is already in use",
            AddrNotAvailable => c"a nonexistent interface was requested or the address is not local",
            OutputQueueFull => c"output queue is full",
            SockOptInvalid => c"invalid socket option",
            ScmpCodeInvalid => c"invalid SCMP code",
            AddrBufTooSmall => c"address buffer error",
            PathExpired => c"path expired",
            NotBound => c"socket is not bound",
            NetworkUnknown => c"network unknown",
            MsgTooLarge => c"message too large",
            SrcAddrUnknown => c"source address unknown",
            BootstrappingFail => c"bootstrapping failed",
            SockTypeUnknown => c"unknown socket type",
            ProtoIncompatible => c"protocol incompatible with the socket type",
            IndexOutOfRange => c"index out of range",
            NoTimestamp => c"no timestamp",
            NotSupported => c"not supported",
            PermissionDenied => c"permission denied",
            ControlMsgNotImplemented => c"control message not implemented",
            ControlServiceConnectFail => c"could not connect to the control plane",
            ControlServiceRequestFail => c"request to the control plane failed",
            ControlServiceResponseInvalid => c"invalid response of the control plane",
            ControlServiceError => c"control plane error",
            TlsSetupFail => c"TLS setup failed",
            QuicHandshakeFail => c"QUIC handshake failed",
            QuicClosed => c"QUIC connection closed",
            Timeout => c"operation timed out",
            TrcInvalid => c"invalid TRC",
            CertInvalid => c"invalid certificate",
            CertChainUnverified => c"certificate chain could not be verified",
            SignatureInvalid => c"invalid signature",
        }
    }

    /// The description of the error.
    pub fn message(self) -> &'static str {
        self.message_cstr().to_str().unwrap_or("unknown error")
    }
}

/// The description of a C error code, `"unknown error"` if the code is not known.
pub fn strerror(code: i32) -> &'static CStr {
    match Error::from_code(code) {
        Some(e) => e.message_cstr(),
        None => c"unknown error",
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for Error {}

/// Converts a `Result` to the C convention: 0 on success, a negative error code on failure.
pub fn to_code(result: Result<()>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(e) => e.code(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip() {
        for code in (-300..0).chain(std::iter::once(0)) {
            if let Some(e) = Error::from_code(code) {
                assert_eq!(e.code(), code);
                assert_ne!(e.message(), "unknown error");
            }
        }
        assert_eq!(Error::from_code(-1), Some(Error::Generic));
        assert_eq!(Error::from_code(-43), Some(Error::ControlServiceError));
        assert_eq!(Error::from_code(-206), Some(Error::ScmpCodeInvalid));
        assert_eq!(Error::from_code(0), None);
        assert_eq!(Error::from_code(-100), None);
    }

    #[test]
    fn strerror_unknown() {
        assert_eq!(strerror(-12345).to_str().unwrap(), "unknown error");
        assert_eq!(strerror(0).to_str().unwrap(), "unknown error");
        assert_eq!(strerror(-3).to_str().unwrap(), "no paths");
    }

    #[test]
    fn to_code_maps() {
        assert_eq!(to_code(Ok(())), 0);
        assert_eq!(to_code(Err(Error::NoPaths)), -3);
    }
}

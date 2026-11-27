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

//! The TLS session of a QUIC client connection: quinn-proto's crypto interface on top of a rustls QUIC client
//! connection, with the crypto provider of this library.

use std::any::Any;
use std::io;
use std::sync::Arc;

use bytes::BytesMut;
use quinn_proto::crypto::{self, CryptoError, ExportKeyingMaterialError, KeyPair, Keys};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use rustls::pki_types::ServerName;
use rustls::quic::{KeyChange, Secrets, Suite, Version};

use super::crypto::{TLS13_AES_128_GCM_SHA256, aes128gcm_tag};

const RETRY_INTEGRITY_KEY_V1: [u8; 16] =
    [0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e];
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb];

/// The TLS configuration of QUIC client connections.
pub struct ClientConfig {
    inner: Arc<rustls::ClientConfig>,
    initial: Suite,
}

impl ClientConfig {
    pub fn new(inner: Arc<rustls::ClientConfig>) -> ClientConfig {
        let initial = TLS13_AES_128_GCM_SHA256.tls13().and_then(|s| s.quic_suite()).expect("the initial cipher suite");
        ClientConfig { inner, initial }
    }
}

impl crypto::ClientConfig for ClientConfig {
    fn start_session(
        self: Arc<Self>, version: u32, server_name: &str, params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        if version != 1 {
            return Err(ConnectError::UnsupportedVersion);
        }
        let name = ServerName::try_from(server_name)
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?
            .to_owned();
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let inner = rustls::quic::ClientConnection::new(self.inner.clone(), Version::V1, name, encoded)
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?;
        Ok(Box::new(Session { inner, suite: self.initial, next_secrets: None, got_handshake_data: false }))
    }
}

struct Session {
    inner: rustls::quic::ClientConnection,
    suite: Suite,
    next_secrets: Option<Secrets>,
    got_handshake_data: bool,
}

fn keys(keys: rustls::quic::Keys) -> Keys {
    Keys {
        header: KeyPair { local: Box::new(HeaderKey(keys.local.header)), remote: Box::new(HeaderKey(keys.remote.header)) },
        packet: KeyPair { local: Box::new(PacketKey(keys.local.packet)), remote: Box::new(PacketKey(keys.remote.packet)) },
    }
}

impl crypto::Session for Session {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        let side = match side {
            Side::Client => rustls::Side::Client,
            Side::Server => rustls::Side::Server,
        };
        keys(self.suite.keys(dst_cid, side, Version::V1))
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.got_handshake_data.then(|| Box::new(self.inner.alpn_protocol().map(|p| p.to_vec())) as Box<dyn Any>)
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.inner.read_hs(buf).map_err(|e| match self.inner.alert() {
            Some(alert) => TransportError {
                code: TransportErrorCode::crypto(alert.into()),
                frame: None,
                reason: e.to_string(),
            },
            None => TransportError {
                code: TransportErrorCode::PROTOCOL_VIOLATION,
                frame: None,
                reason: format!("TLS error: {e}"),
            },
        })?;
        // The ALPN is negotiated, or the handshake is done
        if !self.got_handshake_data && (self.inner.alpn_protocol().is_some() || !self.inner.is_handshaking()) {
            self.got_handshake_data = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match self.inner.quic_transport_parameters() {
            None => Ok(None),
            Some(buf) => TransportParameters::read(Side::Client, &mut io::Cursor::new(buf))
                .map(Some)
                .map_err(|e| e.into()),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let change = match self.inner.write_hs(buf)? {
            KeyChange::Handshake { keys } => keys,
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                keys
            }
        };
        Some(keys(change))
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn crypto::PacketKey>>> {
        let keys = self.next_secrets.as_mut()?.next_packet_keys();
        Some(KeyPair { local: Box::new(PacketKey(keys.local)), remote: Box::new(PacketKey(keys.remote)) })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(tag_start) = payload.len().checked_sub(16) else {
            return false;
        };
        // The pseudo packet of RFC 9001, section 5.8
        let mut pseudo = Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + tag_start);
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        pseudo.extend_from_slice(header);
        pseudo.extend_from_slice(&payload[..tag_start]);
        aes128gcm_tag(&RETRY_INTEGRITY_KEY_V1, &RETRY_INTEGRITY_NONCE_V1, &pseudo)
            .is_some_and(|tag| tag[..] == payload[tag_start..])
    }

    fn export_keying_material(&self, _: &mut [u8], _: &[u8], _: &[u8]) -> Result<(), ExportKeyingMaterialError> {
        // Not needed by the C API
        Err(ExportKeyingMaterialError)
    }
}

struct HeaderKey(Box<dyn rustls::quic::HeaderProtectionKey>);

impl crypto::HeaderKey for HeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        let _ = self.0.decrypt_in_place(&sample[..self.sample_size()], &mut first[0], &mut rest[pn_offset - 1..pn_end]);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        let _ = self.0.encrypt_in_place(&sample[..self.sample_size()], &mut first[0], &mut rest[pn_offset - 1..pn_end]);
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

struct PacketKey(Box<dyn rustls::quic::PacketKey>);

impl crypto::PacketKey for PacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_tag.len() - self.0.tag_len());
        if let Ok(tag) = self.0.encrypt_in_place(packet, header, payload) {
            tag_storage.copy_from_slice(tag.as_ref());
        }
    }

    fn decrypt(&self, packet: u64, header: &[u8], payload: &mut BytesMut) -> Result<(), CryptoError> {
        let plain_len = self.0.decrypt_in_place(packet, header, payload.as_mut()).map_err(|_| CryptoError)?.len();
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

/// The key that the endpoint signs stateless reset tokens with: HMAC-SHA256.
pub struct ResetKey(hmac::Hmac<sha2::Sha256>);

impl ResetKey {
    pub fn new(key: &[u8]) -> ResetKey {
        ResetKey(<hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(key).unwrap())
    }
}

impl crypto::HmacKey for ResetKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        use hmac::Mac;
        let mut mac = self.0.clone();
        mac.update(data);
        signature_out.copy_from_slice(&mac.finalize().into_bytes());
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        use hmac::Mac;
        let mut mac = self.0.clone();
        mac.update(data);
        mac.verify_slice(signature).map_err(|_| CryptoError)
    }
}

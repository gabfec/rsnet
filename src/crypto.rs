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

//! A rustls crypto provider built from RustCrypto crates, which build for every target of the library including the
//! ESP32 (ring and aws-lc-rs do not). It has what the clients of the library need: the TLS 1.3 cipher suites
//! AES-128-GCM-SHA256 and ChaCha20-Poly1305-SHA256, with their QUIC packet and header protection for the QUIC client
//! (feature `quic`), the TLS 1.2 cipher suites ECDHE-ECDSA with AES-128-GCM and ChaCha20-Poly1305 for the https
//! client of the endhost API, the key exchange secp256r1, and the signatures of server certificates and handshakes:
//! ECDSA (P-256 and P-384), and RSA (PKCS #1 v1.5 and PSS, with SHA-256, SHA-384 or SHA-512, keys of 2048 to 8192
//! bits).

use std::sync::Arc;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::Aes128Gcm;
use chacha20poly1305::ChaCha20Poly1305;
#[cfg(not(target_os = "espidf"))]
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape, MessageDecrypter, MessageEncrypter, Nonce,
    OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls12AeadAlgorithm, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls12_aad, make_tls13_aad,
};
use rustls::crypto::{
    ActiveKeyExchange, CryptoProvider, GetRandomFailed, KeyExchangeAlgorithm, KeyProvider, SecureRandom, SharedSecret,
    SupportedKxGroup, WebPkiSupportedAlgorithms, hash, hmac, tls12::PrfUsingHmac, tls13::HkdfUsingHmac,
};
use rustls::pki_types::{AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, alg_id};
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, NamedGroup, ProtocolVersion,
    SignatureScheme, SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite, quic,
};
use sha2::Digest;

/// The crypto provider.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            TLS13_AES_128_GCM_SHA256,
            TLS13_CHACHA20_POLY1305_SHA256,
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![&Secp256r1],
        signature_verification_algorithms: SIGNATURE_ALGORITHMS,
        secure_random: &Random,
        key_provider: &NoKeys,
    }
}

/// Fills a buffer with cryptographically secure random bytes.
pub fn random(buf: &mut [u8]) -> bool {
    use rand_core::RngCore;
    rand_core::OsRng.try_fill_bytes(buf).is_ok()
}

// ---------------------------------------------------------------------------------------------------------------
// Hashes, HMAC and HKDF

struct Sha256Hash;

struct HashContext<D>(D);

impl<D: Digest + Clone + Send + Sync + 'static> hash::Context for HashContext<D> {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(HashContext(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

impl hash::Hash for Sha256Hash {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(HashContext(sha2::Sha256::new()))
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&sha2::Sha256::digest(data))
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> hash::HashAlgorithm {
        hash::HashAlgorithm::SHA256
    }
}

struct HmacSha256;

struct HmacKey(::hmac::Hmac<sha2::Sha256>);

impl hmac::Hmac for HmacSha256 {
    fn with_key(&self, key: &[u8]) -> Box<dyn hmac::Key> {
        Box::new(HmacKey(<::hmac::Hmac<sha2::Sha256> as ::hmac::Mac>::new_from_slice(key).unwrap()))
    }

    fn hash_output_len(&self) -> usize {
        32
    }
}

impl hmac::Key for HmacKey {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> hmac::Tag {
        use ::hmac::Mac;
        let mut mac = self.0.clone();
        mac.update(first);
        for m in middle {
            mac.update(m);
        }
        mac.update(last);
        hmac::Tag::new(&mac.finalize().into_bytes())
    }

    fn tag_len(&self) -> usize {
        32
    }
}

static HKDF_SHA256: HkdfUsingHmac<'static> = HkdfUsingHmac(&HmacSha256);

// ---------------------------------------------------------------------------------------------------------------
// Cipher suites

// The QUIC algorithms of the TLS 1.3 cipher suites, without the QUIC client
#[cfg(feature = "quic")]
const QUIC_AES_128_GCM: Option<&'static dyn quic::Algorithm> = Some(&QuicAlgorithm::Aes128Gcm);
#[cfg(feature = "quic")]
const QUIC_CHACHA20_POLY1305: Option<&'static dyn quic::Algorithm> = Some(&QuicAlgorithm::ChaCha20Poly1305);
#[cfg(not(feature = "quic"))]
const QUIC_AES_128_GCM: Option<&'static dyn quic::Algorithm> = None;
#[cfg(not(feature = "quic"))]
const QUIC_CHACHA20_POLY1305: Option<&'static dyn quic::Algorithm> = None;

/// TLS13_AES_128_GCM_SHA256, which QUIC also uses for the Initial packets.
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite = SupportedCipherSuite::Tls13(&Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &Sha256Hash,
        confidentiality_limit: 1 << 23,
    },
    hkdf_provider: &HKDF_SHA256,
    aead_alg: &AeadAlgorithm::Aes128Gcm,
    quic: QUIC_AES_128_GCM,
});

/// TLS13_CHACHA20_POLY1305_SHA256.
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite = SupportedCipherSuite::Tls13(&Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &Sha256Hash,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HKDF_SHA256,
    aead_alg: &AeadAlgorithm::ChaCha20Poly1305,
    quic: QUIC_CHACHA20_POLY1305,
});

static TLS12_ECDSA_SCHEMES: &[SignatureScheme] =
    &[SignatureScheme::ECDSA_NISTP384_SHA384, SignatureScheme::ECDSA_NISTP256_SHA256];

/// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 of TLS 1.2.
pub static TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            hash_provider: &Sha256Hash,
            confidentiality_limit: 1 << 24,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &AeadAlgorithm::Aes128Gcm,
        prf_provider: &PrfUsingHmac(&HmacSha256),
    });

/// TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 of TLS 1.2.
pub static TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: &Sha256Hash,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &AeadAlgorithm::ChaCha20Poly1305,
        prf_provider: &PrfUsingHmac(&HmacSha256),
    });

static TLS12_RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

/// TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 of TLS 1.2.
pub static TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            hash_provider: &Sha256Hash,
            confidentiality_limit: 1 << 24,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: &AeadAlgorithm::Aes128Gcm,
        prf_provider: &PrfUsingHmac(&HmacSha256),
    });

/// TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 of TLS 1.2.
pub static TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: &Sha256Hash,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: &AeadAlgorithm::ChaCha20Poly1305,
        prf_provider: &PrfUsingHmac(&HmacSha256),
    });

// ---------------------------------------------------------------------------------------------------------------
// The record layer of TLS over TCP, see RFC 8446, section 5.2 and RFC 5288 and RFC 7905 for TLS 1.2

const TAG_LEN: usize = 16;
/// The largest plaintext of a record.
const MAX_FRAGMENT_LEN: usize = 16384;
/// The explicit part of the nonce of AES-GCM in TLS 1.2.
const GCM_EXPLICIT_NONCE_LEN: usize = 8;

/// The AEAD of a cipher suite.
#[derive(Clone, Copy)]
enum AeadAlgorithm {
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    fn key_len(self) -> usize {
        match self {
            AeadAlgorithm::Aes128Gcm => 16,
            AeadAlgorithm::ChaCha20Poly1305 => 32,
        }
    }

    fn aead(self, key: &AeadKey) -> Aead {
        match self {
            AeadAlgorithm::Aes128Gcm => Aead::Aes128Gcm(Box::new(Aes128Gcm::new_from_slice(key.as_ref()).unwrap())),
            AeadAlgorithm::ChaCha20Poly1305 => {
                Aead::ChaCha20Poly1305(Box::new(ChaCha20Poly1305::new_from_slice(key.as_ref()).unwrap()))
            }
        }
    }

    fn secrets(self, key: AeadKey, iv: Iv) -> ConnectionTrafficSecrets {
        match self {
            AeadAlgorithm::Aes128Gcm => ConnectionTrafficSecrets::Aes128Gcm { key, iv },
            AeadAlgorithm::ChaCha20Poly1305 => ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv },
        }
    }
}

/// The encrypter or decrypter of the records of a direction.
struct RecordKey {
    aead: Aead,
    iv: Iv,
    /// Whether the record has the explicit nonce of AES-GCM in TLS 1.2.
    explicit_nonce: bool,
}

/// TLS 1.3, whose records have the content type at the end of their plaintext.
struct Tls13Record(RecordKey);

impl MessageEncrypter for Tls13Record {
    fn encrypt(&mut self, msg: OutboundPlainMessage<'_>, seq: u64) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());
        let nonce = Nonce::new(&self.0.iv, seq).0;
        let tag = self.0.aead.encrypt(&nonce, &make_tls13_aad(total_len), payload.as_mut()).ok_or(Error::EncryptError)?;
        payload.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl MessageDecrypter for Tls13Record {
    fn decrypt<'a>(&mut self, mut msg: InboundOpaqueMessage<'a>, seq: u64) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        let plain_len = payload.len().checked_sub(TAG_LEN).ok_or(Error::DecryptError)?;
        let aad = make_tls13_aad(payload.len());
        let nonce = Nonce::new(&self.0.iv, seq).0;
        let (plain, tag) = payload.split_at_mut(plain_len);
        if !self.0.aead.decrypt(&nonce, &aad, plain, tag) {
            return Err(Error::DecryptError);
        }
        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}

impl Tls13AeadAlgorithm for AeadAlgorithm {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Tls13Record(RecordKey { aead: self.aead(&key), iv, explicit_nonce: false }))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Tls13Record(RecordKey { aead: self.aead(&key), iv, explicit_nonce: false }))
    }

    fn key_len(&self) -> usize {
        AeadAlgorithm::key_len(*self)
    }

    fn extract_keys(&self, key: AeadKey, iv: Iv) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(self.secrets(key, iv))
    }
}

/// TLS 1.2, whose AES-GCM records start with the explicit part of the nonce.
struct Tls12Record(RecordKey);

impl MessageEncrypter for Tls12Record {
    fn encrypt(&mut self, msg: OutboundPlainMessage<'_>, seq: u64) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        let nonce = Nonce::new(&self.0.iv, seq).0;
        let explicit_len = if self.0.explicit_nonce { GCM_EXPLICIT_NONCE_LEN } else { 0 };
        payload.extend_from_slice(&nonce[4..4 + explicit_len]);
        payload.extend_from_chunks(&msg.payload);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());
        let tag = self.0.aead.encrypt(&nonce, &aad, &mut payload.as_mut()[explicit_len..]).ok_or(Error::EncryptError)?;
        payload.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + if self.0.explicit_nonce { GCM_EXPLICIT_NONCE_LEN } else { 0 } + TAG_LEN
    }
}

impl MessageDecrypter for Tls12Record {
    fn decrypt<'a>(&mut self, mut msg: InboundOpaqueMessage<'a>, seq: u64) -> Result<InboundPlainMessage<'a>, Error> {
        let explicit_len = if self.0.explicit_nonce { GCM_EXPLICIT_NONCE_LEN } else { 0 };
        let payload = &mut msg.payload;
        let plain_len = payload.len().checked_sub(explicit_len + TAG_LEN).ok_or(Error::DecryptError)?;
        let mut nonce = Nonce::new(&self.0.iv, seq).0;
        if self.0.explicit_nonce {
            nonce[4..].copy_from_slice(&payload[..GCM_EXPLICIT_NONCE_LEN]);
        }
        let aad = make_tls12_aad(seq, msg.typ, msg.version, plain_len);
        let (plain, tag) = payload[explicit_len..].split_at_mut(plain_len);
        if !self.0.aead.decrypt(&nonce, &aad, plain, tag) {
            return Err(Error::DecryptError);
        }
        if plain_len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }
        payload.copy_within(explicit_len..explicit_len + plain_len, 0);
        payload.truncate(plain_len);
        Ok(msg.into_plain_message())
    }
}

impl AeadAlgorithm {
    /// The IV of a direction of TLS 1.2: the fixed IV, and for AES-GCM the explicit nonce of the first record, whose
    /// later explicit nonces are the sequence numbers XORed into it.
    fn tls12_iv(self, iv: &[u8], explicit: &[u8]) -> Iv {
        let mut full = [0u8; 12];
        match self {
            AeadAlgorithm::Aes128Gcm => {
                full[..4].copy_from_slice(iv);
                full[4..].copy_from_slice(explicit);
            }
            AeadAlgorithm::ChaCha20Poly1305 => full.copy_from_slice(iv),
        }
        Iv::new(full)
    }

    fn tls12_key(self, key: &AeadKey, iv: Iv) -> RecordKey {
        RecordKey { aead: self.aead(key), iv, explicit_nonce: matches!(self, AeadAlgorithm::Aes128Gcm) }
    }
}

impl Tls12AeadAlgorithm for AeadAlgorithm {
    fn encrypter(&self, key: AeadKey, iv: &[u8], explicit: &[u8]) -> Box<dyn MessageEncrypter> {
        Box::new(Tls12Record(self.tls12_key(&key, self.tls12_iv(iv, explicit))))
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        // The explicit nonce of each record replaces the last 8 bytes
        Box::new(Tls12Record(self.tls12_key(&key, self.tls12_iv(iv, &[0u8; GCM_EXPLICIT_NONCE_LEN]))))
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        match self {
            AeadAlgorithm::Aes128Gcm => KeyBlockShape { enc_key_len: 16, fixed_iv_len: 4, explicit_nonce_len: 8 },
            AeadAlgorithm::ChaCha20Poly1305 => {
                KeyBlockShape { enc_key_len: 32, fixed_iv_len: 12, explicit_nonce_len: 0 }
            }
        }
    }

    fn extract_keys(
        &self, key: AeadKey, iv: &[u8], explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(self.secrets(key, self.tls12_iv(iv, explicit)))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// QUIC packet and header protection, see RFC 9001, section 5

#[cfg(feature = "quic")]
#[derive(Clone, Copy)]
enum QuicAlgorithm {
    Aes128Gcm,
    ChaCha20Poly1305,
}

enum Aead {
    Aes128Gcm(Box<Aes128Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

impl Aead {
    fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> Option<[u8; 16]> {
        let nonce = aes_gcm::Nonce::from(*nonce);
        let tag = match self {
            Aead::Aes128Gcm(c) => c.encrypt_in_place_detached(&nonce, aad, buf),
            Aead::ChaCha20Poly1305(c) => c.encrypt_in_place_detached(&nonce, aad, buf),
        };
        tag.ok().map(|t| t.into())
    }

    fn decrypt(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8], tag: &[u8]) -> bool {
        let nonce = aes_gcm::Nonce::from(*nonce);
        let Ok(tag) = <[u8; 16]>::try_from(tag) else {
            return false;
        };
        let tag = aes_gcm::Tag::from(tag);
        match self {
            Aead::Aes128Gcm(c) => c.decrypt_in_place_detached(&nonce, aad, buf, &tag),
            Aead::ChaCha20Poly1305(c) => c.decrypt_in_place_detached(&nonce, aad, buf, &tag),
        }
        .is_ok()
    }
}

/// Encrypts with AES-128-GCM under a fixed key and nonce, for the integrity tag of Retry packets.
#[cfg(feature = "quic")]
pub fn aes128gcm_tag(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8]) -> Option<[u8; 16]> {
    Aead::Aes128Gcm(Box::new(Aes128Gcm::new(key.into()))).encrypt(nonce, aad, &mut [])
}

#[cfg(feature = "quic")]
struct PacketKey {
    aead: Aead,
    iv: Iv,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

#[cfg(feature = "quic")]
impl quic::PacketKey for PacketKey {
    fn encrypt_in_place(&self, packet_number: u64, header: &[u8], payload: &mut [u8]) -> Result<quic::Tag, Error> {
        let nonce = Nonce::new(&self.iv, packet_number).0;
        let tag = self.aead.encrypt(&nonce, header, payload).ok_or(Error::EncryptError)?;
        Ok(quic::Tag::from(&tag[..]))
    }

    fn decrypt_in_place<'a>(
        &self, packet_number: u64, header: &[u8], payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let plain_len = payload.len().checked_sub(16).ok_or(Error::DecryptError)?;
        let (plain, tag) = payload.split_at_mut(plain_len);
        let nonce = Nonce::new(&self.iv, packet_number).0;
        if !self.aead.decrypt(&nonce, header, plain, tag) {
            return Err(Error::DecryptError);
        }
        Ok(plain)
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

#[cfg(feature = "quic")]
enum HeaderKey {
    Aes128(Box<aes::Aes128>),
    ChaCha20([u8; 32]),
}

#[cfg(feature = "quic")]
impl HeaderKey {
    // The mask of a sample, see RFC 9001, section 5.4
    fn mask(&self, sample: &[u8]) -> Result<[u8; 5], Error> {
        let sample: &[u8; 16] = sample.get(..16).and_then(|s| s.try_into().ok()).ok_or(Error::General("sample".into()))?;
        let mut mask = [0u8; 5];
        match self {
            HeaderKey::Aes128(cipher) => {
                use aes::cipher::BlockEncrypt;
                let mut block = aes::Block::from(*sample);
                cipher.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..5]);
            }
            HeaderKey::ChaCha20(key) => {
                use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
                let counter = u32::from_le_bytes(sample[..4].try_into().unwrap());
                let mut cipher = chacha20::ChaCha20::new(key.into(), sample[4..].into());
                cipher.seek(u64::from(counter) * 64);
                cipher.apply_keystream(&mut mask);
            }
        }
        Ok(mask)
    }

    fn apply(&self, sample: &[u8], first: &mut u8, packet_number: &mut [u8], masked: bool) -> Result<(), Error> {
        let mask = self.mask(sample)?;
        // A long header protects the 4 low bits of the first byte, a short header the 5 low bits
        let bits = if *first & 0x80 != 0 { 0x0f } else { 0x1f };
        let first_plain = if masked { *first ^ (mask[0] & bits) } else { *first };
        *first ^= mask[0] & bits;
        let pn_len = usize::from(first_plain & 0x03) + 1;
        for (b, m) in packet_number.iter_mut().zip(&mask[1..]).take(pn_len) {
            *b ^= m;
        }
        Ok(())
    }
}

#[cfg(feature = "quic")]
impl quic::HeaderProtectionKey for HeaderKey {
    fn encrypt_in_place(&self, sample: &[u8], first: &mut u8, packet_number: &mut [u8]) -> Result<(), Error> {
        self.apply(sample, first, packet_number, false)
    }

    fn decrypt_in_place(&self, sample: &[u8], first: &mut u8, packet_number: &mut [u8]) -> Result<(), Error> {
        self.apply(sample, first, packet_number, true)
    }

    fn sample_len(&self) -> usize {
        16
    }
}

#[cfg(feature = "quic")]
impl quic::Algorithm for QuicAlgorithm {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        let (aead, confidentiality_limit, integrity_limit) = match self {
            QuicAlgorithm::Aes128Gcm => {
                (Aead::Aes128Gcm(Box::new(Aes128Gcm::new_from_slice(key.as_ref()).unwrap())), 1 << 23, 1 << 52)
            }
            QuicAlgorithm::ChaCha20Poly1305 => (
                Aead::ChaCha20Poly1305(Box::new(ChaCha20Poly1305::new_from_slice(key.as_ref()).unwrap())),
                u64::MAX,
                1 << 36,
            ),
        };
        Box::new(PacketKey { aead, iv, confidentiality_limit, integrity_limit })
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        match self {
            QuicAlgorithm::Aes128Gcm => {
                Box::new(HeaderKey::Aes128(Box::new(aes::cipher::KeyInit::new_from_slice(key.as_ref()).unwrap())))
            }
            QuicAlgorithm::ChaCha20Poly1305 => Box::new(HeaderKey::ChaCha20(key.as_ref().try_into().unwrap())),
        }
    }

    fn aead_key_len(&self) -> usize {
        match self {
            QuicAlgorithm::Aes128Gcm => 16,
            QuicAlgorithm::ChaCha20Poly1305 => 32,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Key exchange

#[derive(Debug)]
struct Secp256r1;

struct Secp256r1Exchange {
    secret: p256::ecdh::EphemeralSecret,
    public: Vec<u8>,
}

impl SupportedKxGroup for Secp256r1 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let secret = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        let public = p256::EncodedPoint::from(secret.public_key()).as_bytes().to_vec();
        Ok(Box::new(Secp256r1Exchange { secret, public }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

impl ActiveKeyExchange for Secp256r1Exchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer = p256::PublicKey::from_sec1_bytes(peer_pub_key)
            .map_err(|_| Error::from(rustls::PeerMisbehaved::InvalidKeyShare))?;
        Ok(SharedSecret::from(&self.secret.diffie_hellman(&peer).raw_secret_bytes()[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Signatures of server certificates and of the handshake

#[derive(Debug)]
struct EcdsaVerify {
    curve: AlgorithmIdentifier,
    hash: AlgorithmIdentifier,
}

static ECDSA_P256_SHA256: EcdsaVerify = EcdsaVerify { curve: alg_id::ECDSA_P256, hash: alg_id::ECDSA_SHA256 };
static ECDSA_P256_SHA384: EcdsaVerify = EcdsaVerify { curve: alg_id::ECDSA_P256, hash: alg_id::ECDSA_SHA384 };
static ECDSA_P384_SHA256: EcdsaVerify = EcdsaVerify { curve: alg_id::ECDSA_P384, hash: alg_id::ECDSA_SHA256 };
static ECDSA_P384_SHA384: EcdsaVerify = EcdsaVerify { curve: alg_id::ECDSA_P384, hash: alg_id::ECDSA_SHA384 };

impl SignatureVerificationAlgorithm for EcdsaVerify {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        let hash = if self.hash == alg_id::ECDSA_SHA256 {
            sha2::Sha256::digest(message).to_vec()
        } else {
            sha2::Sha384::digest(message).to_vec()
        };
        #[cfg(target_os = "espidf")]
        let valid = {
            let bits = if self.curve == alg_id::ECDSA_P256 { 256 } else { 384 };
            crate::util::idf_crypto::is_point(bits, public_key)
                && crate::util::idf_crypto::ecdsa_verify(bits, public_key, &hash, signature)
        };
        #[cfg(not(target_os = "espidf"))]
        let valid = if self.curve == alg_id::ECDSA_P256 {
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
            let sig = p256::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
            key.verify_prehash(&hash, &sig).is_ok()
        } else {
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
            let sig = p384::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
            key.verify_prehash(&hash, &sig).is_ok()
        };
        if valid { Ok(()) } else { Err(InvalidSignature) }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.curve
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.hash
    }
}

/// The hash of an RSA signature.
#[derive(Debug, Clone, Copy)]
enum RsaHash {
    Sha256,
    Sha384,
    Sha512,
}

/// An RSA signature, PKCS #1 v1.5 (TLS 1.2 handshakes and certificates) or PSS with the RSA encryption key of a
/// certificate (rsaEncryption, TLS 1.3 handshakes), see RFC 8446, section 4.2.3.
#[derive(Debug)]
struct RsaVerify {
    pss: bool,
    hash: RsaHash,
}

/// The smallest and the largest RSA keys, those that webpki accepts with ring.
const RSA_MIN_BITS: usize = 2048;
const RSA_MAX_BITS: usize = 8192;

/// Parses the RSAPublicKey of a SubjectPublicKeyInfo of RSA, with a key of 2048 to 8192 bits.
fn rsa_public_key(public_key: &[u8]) -> Result<rsa::RsaPublicKey, InvalidSignature> {
    use rsa::pkcs1::der::Decode;
    use rsa::traits::PublicKeyParts;
    let key = rsa::pkcs1::RsaPublicKey::from_der(public_key).map_err(|_| InvalidSignature)?;
    let n = rsa::BigUint::from_bytes_be(key.modulus.as_bytes());
    let e = rsa::BigUint::from_bytes_be(key.public_exponent.as_bytes());
    let key = rsa::RsaPublicKey::new_with_max_size(n, e, RSA_MAX_BITS).map_err(|_| InvalidSignature)?;
    if key.n().bits() < RSA_MIN_BITS {
        return Err(InvalidSignature);
    }
    Ok(key)
}

/// Verifies an RSA signature of a message with a hash.
fn verify_rsa<D>(key: &rsa::RsaPublicKey, pss: bool, message: &[u8], signature: &[u8]) -> rsa::Result<()>
where
    D: Digest + sha2::digest::DynDigest + sha2::digest::const_oid::AssociatedOid + Send + Sync + 'static,
{
    let hashed = D::digest(message);
    if pss {
        key.verify(rsa::pss::Pss::new::<D>(), &hashed, signature)
    } else {
        key.verify(rsa::Pkcs1v15Sign::new::<D>(), &hashed, signature)
    }
}

impl SignatureVerificationAlgorithm for RsaVerify {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        let key = rsa_public_key(public_key)?;
        let result = match self.hash {
            RsaHash::Sha256 => verify_rsa::<sha2::Sha256>(&key, self.pss, message, signature),
            RsaHash::Sha384 => verify_rsa::<sha2::Sha384>(&key, self.pss, message, signature),
            RsaHash::Sha512 => verify_rsa::<sha2::Sha512>(&key, self.pss, message, signature),
        };
        result.map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match (self.hash, self.pss) {
            (RsaHash::Sha256, false) => alg_id::RSA_PKCS1_SHA256,
            (RsaHash::Sha384, false) => alg_id::RSA_PKCS1_SHA384,
            (RsaHash::Sha512, false) => alg_id::RSA_PKCS1_SHA512,
            (RsaHash::Sha256, true) => alg_id::RSA_PSS_SHA256,
            (RsaHash::Sha384, true) => alg_id::RSA_PSS_SHA384,
            (RsaHash::Sha512, true) => alg_id::RSA_PSS_SHA512,
        }
    }
}

static RSA_PKCS1_SHA256: RsaVerify = RsaVerify { pss: false, hash: RsaHash::Sha256 };
static RSA_PKCS1_SHA384: RsaVerify = RsaVerify { pss: false, hash: RsaHash::Sha384 };
static RSA_PKCS1_SHA512: RsaVerify = RsaVerify { pss: false, hash: RsaHash::Sha512 };
static RSA_PSS_SHA256: RsaVerify = RsaVerify { pss: true, hash: RsaHash::Sha256 };
static RSA_PSS_SHA384: RsaVerify = RsaVerify { pss: true, hash: RsaHash::Sha384 };
static RSA_PSS_SHA512: RsaVerify = RsaVerify { pss: true, hash: RsaHash::Sha512 };

static SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &ECDSA_P256_SHA256,
        &ECDSA_P256_SHA384,
        &ECDSA_P384_SHA256,
        &ECDSA_P384_SHA384,
        &RSA_PKCS1_SHA256,
        &RSA_PKCS1_SHA384,
        &RSA_PKCS1_SHA512,
        &RSA_PSS_SHA256,
        &RSA_PSS_SHA384,
        &RSA_PSS_SHA512,
    ],
    mapping: &[
        // TLS 1.2 does not tie the curve to the scheme
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[&ECDSA_P384_SHA384, &ECDSA_P256_SHA384]),
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[&ECDSA_P256_SHA256, &ECDSA_P384_SHA256]),
        (SignatureScheme::RSA_PSS_SHA512, &[&RSA_PSS_SHA512]),
        (SignatureScheme::RSA_PSS_SHA384, &[&RSA_PSS_SHA384]),
        (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_SHA256]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[&RSA_PKCS1_SHA512]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[&RSA_PKCS1_SHA384]),
        (SignatureScheme::RSA_PKCS1_SHA256, &[&RSA_PKCS1_SHA256]),
    ],
};

/// The signature algorithms of the provider.
pub fn signature_algorithms() -> WebPkiSupportedAlgorithms {
    SIGNATURE_ALGORITHMS
}

// ---------------------------------------------------------------------------------------------------------------
// Randomness and keys

#[derive(Debug)]
struct Random;

impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        if random(buf) { Ok(()) } else { Err(GetRandomFailed) }
    }
}

/// The client does not authenticate itself, so it has no keys.
#[derive(Debug)]
struct NoKeys;

impl KeyProvider for NoKeys {
    fn load_private_key(&self, _: PrivateKeyDer<'static>) -> Result<Arc<dyn rustls::sign::SigningKey>, Error> {
        Err(Error::General("client certificates are not supported".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "quic")]
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    // The protection of a packet with ChaCha20-Poly1305, RFC 9001, appendix A.5
    #[cfg(feature = "quic")]
    #[test]
    fn chacha20_short_header_packet() {
        let key = hex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8");
        let iv: [u8; 12] = hex("e0459b3474bdd0e44a41c144").try_into().unwrap();
        let hp = hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4");
        let pn = 654360564u64;
        let header = hex("4200bff4");
        let mut payload = hex("01");

        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&key);
        let packet_key = quic::Algorithm::packet_key(&QuicAlgorithm::ChaCha20Poly1305, AeadKey::from(key_bytes), Iv::from(iv));
        let tag = packet_key.encrypt_in_place(pn, &header, &mut payload).unwrap();
        let mut sealed = payload.clone();
        sealed.extend_from_slice(tag.as_ref());
        assert_eq!(sealed, hex("655e5cd55c41f69080575d7999c25a5bfb"));

        let mut hp_bytes = [0u8; 32];
        hp_bytes.copy_from_slice(&hp);
        let hp_key = quic::Algorithm::header_protection_key(&QuicAlgorithm::ChaCha20Poly1305, AeadKey::from(hp_bytes));
        let mut first = header[0];
        let mut pn_bytes = header[1..].to_vec();
        hp_key.encrypt_in_place(&sealed[1..17], &mut first, &mut pn_bytes).unwrap();
        assert_eq!(first, 0x4c);
        assert_eq!(pn_bytes, hex("fe4189"));

        hp_key.decrypt_in_place(&sealed[1..17], &mut first, &mut pn_bytes).unwrap();
        assert_eq!(first, header[0]);
        assert_eq!(pn_bytes, header[1..]);
        assert_eq!(packet_key.decrypt_in_place(pn, &header, &mut sealed).unwrap(), &[0x01]);
    }

    #[cfg(feature = "quic")]
    #[test]
    fn retry_integrity_tag() {
        // RFC 9001, appendix A.4: the tag of a Retry packet
        let key: [u8; 16] = hex("be0c690b9f66575a1d766b54e368c84e").try_into().unwrap();
        let nonce: [u8; 12] = hex("461599d35d632bf2239825bb").try_into().unwrap();
        let mut pseudo = vec![8];
        pseudo.extend_from_slice(&hex("8394c8f03e515708"));
        pseudo.extend_from_slice(&hex("ff000000010008f067a5502a4262b5746f6b656e"));
        assert_eq!(aes128gcm_tag(&key, &nonce, &pseudo).unwrap().to_vec(), hex("04a265ba2eff4d829058fb3f0f2496ba"));
    }

    // RSA keys have 2048 to 8192 bits
    #[test]
    fn rsa_key_sizes() {
        use rsa::pkcs1::EncodeRsaPublicKey;
        let der = |bits: usize| {
            // An odd modulus of the size, which does not have to be a product of primes to be parsed
            let n = (rsa::BigUint::from(1u8) << (bits - 1)) + rsa::BigUint::from(1u8);
            let key = rsa::RsaPublicKey::new_with_max_size(n, rsa::BigUint::from(65537u32), 16384).unwrap();
            key.to_pkcs1_der().unwrap().as_bytes().to_vec()
        };
        assert!(rsa_public_key(&der(1024)).is_err());
        assert!(rsa_public_key(&der(2047)).is_err());
        assert!(rsa_public_key(&der(2048)).is_ok());
        assert!(rsa_public_key(&der(8192)).is_ok());
        assert!(rsa_public_key(&der(8193)).is_err());
    }

    #[test]
    fn key_exchange_agrees() {
        let a = Secp256r1.start().unwrap();
        let b = Secp256r1.start().unwrap();
        let (a_pub, b_pub) = (a.pub_key().to_vec(), b.pub_key().to_vec());
        let s1 = a.complete(&b_pub).unwrap();
        let s2 = b.complete(&a_pub).unwrap();
        assert_eq!(s1.secret_bytes(), s2.secret_bytes());
    }
}

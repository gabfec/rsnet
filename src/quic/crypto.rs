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

//! A rustls crypto provider for QUIC, built from RustCrypto crates, which build for every target of the library
//! including the ESP32 (ring and aws-lc-rs do not). It has what a QUIC client needs: the TLS 1.3 cipher suites
//! AES-128-GCM-SHA256 and ChaCha20-Poly1305-SHA256 with their QUIC packet and header protection, the key exchange
//! secp256r1, and the ECDSA signatures of server certificates (P-256 and P-384).
//!
//! The record layer of TLS over TCP is not used by QUIC, so its encrypters and decrypters refuse to work.

use std::sync::Arc;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::Aes128Gcm;
use chacha20poly1305::ChaCha20Poly1305;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter, Nonce,
    OutboundOpaqueMessage, OutboundPlainMessage, Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::{
    ActiveKeyExchange, CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, SharedSecret, SupportedKxGroup,
    WebPkiSupportedAlgorithms, hash, hmac, tls13::HkdfUsingHmac,
};
use rustls::pki_types::{AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, alg_id};
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, Error, NamedGroup, SignatureScheme, SupportedCipherSuite,
    Tls13CipherSuite, quic,
};
use sha2::Digest;

/// The crypto provider.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![TLS13_AES_128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256],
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

/// TLS13_AES_128_GCM_SHA256, which QUIC also uses for the Initial packets.
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite = SupportedCipherSuite::Tls13(&Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &Sha256Hash,
        confidentiality_limit: 1 << 23,
    },
    hkdf_provider: &HKDF_SHA256,
    aead_alg: &NoRecordLayer(16),
    quic: Some(&QuicAlgorithm::Aes128Gcm),
});

/// TLS13_CHACHA20_POLY1305_SHA256.
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite = SupportedCipherSuite::Tls13(&Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &Sha256Hash,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HKDF_SHA256,
    aead_alg: &NoRecordLayer(32),
    quic: Some(&QuicAlgorithm::ChaCha20Poly1305),
});

/// The AEAD of the TLS record layer, which QUIC does not use: it only knows the length of the key.
struct NoRecordLayer(usize);

struct NoRecords;

impl MessageEncrypter for NoRecords {
    fn encrypt(&mut self, _: OutboundPlainMessage<'_>, _: u64) -> Result<OutboundOpaqueMessage, Error> {
        Err(Error::EncryptError)
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + 16
    }
}

impl MessageDecrypter for NoRecords {
    fn decrypt<'a>(&mut self, _: InboundOpaqueMessage<'a>, _: u64) -> Result<InboundPlainMessage<'a>, Error> {
        Err(Error::DecryptError)
    }
}

impl Tls13AeadAlgorithm for NoRecordLayer {
    fn encrypter(&self, _: AeadKey, _: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(NoRecords)
    }

    fn decrypter(&self, _: AeadKey, _: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(NoRecords)
    }

    fn key_len(&self) -> usize {
        self.0
    }

    fn extract_keys(&self, _: AeadKey, _: Iv) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// QUIC packet and header protection, see RFC 9001, section 5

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
pub fn aes128gcm_tag(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8]) -> Option<[u8; 16]> {
    Aead::Aes128Gcm(Box::new(Aes128Gcm::new(key.into()))).encrypt(nonce, aad, &mut [])
}

struct PacketKey {
    aead: Aead,
    iv: Iv,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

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

enum HeaderKey {
    Aes128(Box<aes::Aes128>),
    ChaCha20([u8; 32]),
}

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

static SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&ECDSA_P256_SHA256, &ECDSA_P256_SHA384, &ECDSA_P384_SHA256, &ECDSA_P384_SHA384],
    mapping: &[
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[&ECDSA_P256_SHA256]),
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[&ECDSA_P384_SHA384]),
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

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    // The protection of a packet with ChaCha20-Poly1305, RFC 9001, appendix A.5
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

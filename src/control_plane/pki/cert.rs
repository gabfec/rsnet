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

//! The certificates of the control-plane PKI of SCION and their rules, which TRCs and certificate chains share.
//! <https://docs.scion.org/en/latest/cryptography/certificates.html>

use std::ops::Range;

use sha2::Digest;

use super::der::{self, BIT_STRING, CONSTRUCTED, CONTEXT_SPECIFIC, DerError, DerResult, OCTET_STRING, Reader, SEQUENCE};
use crate::error::{Error, Result};
use crate::ia::Ia;

// The OIDs of SCION, see https://docs.scion.org/en/latest/cryptography/certificates.html
const OID_SCION_IA: &[u8] = b"\x2b\x06\x01\x04\x01\x83\xb0\x1c\x01\x02\x01";
const OID_SCION_KP_SENSITIVE: &[u8] = b"\x2b\x06\x01\x04\x01\x83\xb0\x1c\x01\x03\x01";
const OID_SCION_KP_REGULAR: &[u8] = b"\x2b\x06\x01\x04\x01\x83\xb0\x1c\x01\x03\x02";
const OID_SCION_KP_ROOT: &[u8] = b"\x2b\x06\x01\x04\x01\x83\xb0\x1c\x01\x03\x03";

const OID_SERVER_AUTH: &[u8] = b"\x2b\x06\x01\x05\x05\x07\x03\x01";
const OID_CLIENT_AUTH: &[u8] = b"\x2b\x06\x01\x05\x05\x07\x03\x02";
const OID_TIME_STAMPING: &[u8] = b"\x2b\x06\x01\x05\x05\x07\x03\x08";

const OID_BASIC_CONSTRAINTS: &[u8] = b"\x55\x1d\x13";
const OID_SUBJECT_KEY_IDENTIFIER: &[u8] = b"\x55\x1d\x0e";
const OID_AUTHORITY_KEY_IDENTIFIER: &[u8] = b"\x55\x1d\x23";
const OID_KEY_USAGE: &[u8] = b"\x55\x1d\x0f";
const OID_EXT_KEY_USAGE: &[u8] = b"\x55\x1d\x25";
const OID_SUBJECT_ALT_NAME: &[u8] = b"\x55\x1d\x11";
const OID_CERTIFICATE_POLICIES: &[u8] = b"\x55\x1d\x20";
const OID_NS_CERT_TYPE: &[u8] = b"\x60\x86\x48\x01\x86\xf8\x42\x01\x01";

pub(crate) const OID_ECDSA_SHA256: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x03\x02";
pub(crate) const OID_ECDSA_SHA384: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x03\x03";
pub(crate) const OID_ECDSA_SHA512: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x03\x04";
pub(crate) const OID_SHA256: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x02\x01";
pub(crate) const OID_SHA384: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x02\x02";
pub(crate) const OID_SHA512: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x02\x03";

const OID_EC_PUBLIC_KEY: &[u8] = b"\x2a\x86\x48\xce\x3d\x02\x01";
const OID_P256: &[u8] = b"\x2a\x86\x48\xce\x3d\x03\x01\x07";
const OID_P384: &[u8] = b"\x2b\x81\x04\x00\x22";
const OID_P521: &[u8] = b"\x2b\x81\x04\x00\x23";

// The bits of the key usage extension, as the first byte of the bit string has them
const KU_DIGITAL_SIGNATURE: u8 = 0x80;
const KU_KEY_CERT_SIGN: u8 = 0x04;

/// The type of a certificate of the control-plane PKI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertType {
    Invalid,
    Sensitive,
    Regular,
    Root,
    Ca,
    As,
}

/// A hash algorithm of the signatures of the control plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    /// The hash algorithm of an ECDSA signature algorithm.
    pub fn of_ecdsa(oid: &[u8]) -> Option<HashAlg> {
        match oid {
            OID_ECDSA_SHA256 => Some(HashAlg::Sha256),
            OID_ECDSA_SHA384 => Some(HashAlg::Sha384),
            OID_ECDSA_SHA512 => Some(HashAlg::Sha512),
            _ => None,
        }
    }

    /// The hash algorithm of a digest algorithm.
    pub fn of_digest(oid: &[u8]) -> Option<HashAlg> {
        match oid {
            OID_SHA256 => Some(HashAlg::Sha256),
            OID_SHA384 => Some(HashAlg::Sha384),
            OID_SHA512 => Some(HashAlg::Sha512),
            _ => None,
        }
    }

    /// The hash of the concatenation of the parts.
    pub fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        fn digest<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut d = D::new();
            for part in parts {
                d.update(part);
            }
            d.finalize().to_vec()
        }
        match self {
            HashAlg::Sha256 => digest::<sha2::Sha256>(parts),
            HashAlg::Sha384 => digest::<sha2::Sha384>(parts),
            HashAlg::Sha512 => digest::<sha2::Sha512>(parts),
        }
    }
}

/// The public key of a certificate. Only ECDSA keys are used by the control plane.
#[derive(Clone)]
enum PublicKey {
    #[cfg(not(target_os = "espidf"))]
    P256(p256::ecdsa::VerifyingKey),
    #[cfg(not(target_os = "espidf"))]
    P384(p384::ecdsa::VerifyingKey),
    #[cfg(not(target_os = "espidf"))]
    P521(p521::ecdsa::VerifyingKey),
    /// On the ESP32 the uncompressed point of a key of the NIST curve of `bits` bits, verified with mbedTLS
    #[cfg(target_os = "espidf")]
    Ec { bits: usize, point: Vec<u8> },
    /// A key of another kind, which cannot verify the signatures of the control plane.
    Other,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            #[cfg(not(target_os = "espidf"))]
            PublicKey::P256(_) => "P256",
            #[cfg(not(target_os = "espidf"))]
            PublicKey::P384(_) => "P384",
            #[cfg(not(target_os = "espidf"))]
            PublicKey::P521(_) => "P521",
            #[cfg(target_os = "espidf")]
            PublicKey::Ec { bits: 256, .. } => "P256",
            #[cfg(target_os = "espidf")]
            PublicKey::Ec { bits: 384, .. } => "P384",
            #[cfg(target_os = "espidf")]
            PublicKey::Ec { .. } => "P521",
            PublicKey::Other => "Other",
        })
    }
}

impl PublicKey {
    fn parse(spki: &[u8]) -> DerResult<PublicKey> {
        let mut r = Reader::new(spki);
        let (alg, params) = r.algorithm()?;
        let point = r.read(BIT_STRING)?;
        let (&unused, point) = point.split_first().ok_or(DerError)?;
        if !r.is_empty() || unused != 0 {
            return Err(DerError);
        }
        if alg != OID_EC_PUBLIC_KEY {
            return Ok(PublicKey::Other);
        }
        let curve = Reader::new(params.ok_or(DerError)?).oid()?;
        PublicKey::from_point(curve, point)
    }

    /// The key of an elliptic curve (by its OID) from its point.
    #[cfg(not(target_os = "espidf"))]
    fn from_point(curve: &[u8], point: &[u8]) -> DerResult<PublicKey> {
        let key = match curve {
            OID_P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(point).map(PublicKey::P256),
            OID_P384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(point).map(PublicKey::P384),
            OID_P521 => p521::ecdsa::VerifyingKey::from_sec1_bytes(point).map(PublicKey::P521),
            _ => return Err(DerError),
        };
        key.map_err(|_| DerError)
    }

    /// The key of an elliptic curve (by its OID) from its point, which mbedTLS checks when it verifies.
    #[cfg(target_os = "espidf")]
    fn from_point(curve: &[u8], point: &[u8]) -> DerResult<PublicKey> {
        let bits = match curve {
            OID_P256 => 256,
            OID_P384 => 384,
            OID_P521 => 521,
            _ => return Err(DerError),
        };
        if !crate::util::idf_crypto::is_point(bits, point) {
            return Err(DerError);
        }
        Ok(PublicKey::Ec { bits, point: point.to_vec() })
    }

    /// Verifies a DER encoded ECDSA signature of a hash.
    #[cfg(target_os = "espidf")]
    fn verify_prehash(&self, hash: &[u8], signature: &[u8]) -> bool {
        match self {
            PublicKey::Ec { bits, point } => crate::util::idf_crypto::ecdsa_verify(*bits, point, hash, signature),
            PublicKey::Other => false,
        }
    }

    /// Verifies a DER encoded ECDSA signature of a hash.
    #[cfg(not(target_os = "espidf"))]
    fn verify_prehash(&self, hash: &[u8], signature: &[u8]) -> bool {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        match self {
            PublicKey::P256(key) => p256::ecdsa::Signature::from_der(signature)
                .is_ok_and(|s| key.verify_prehash(hash, &s).is_ok()),
            PublicKey::P384(key) => p384::ecdsa::Signature::from_der(signature)
                .is_ok_and(|s| key.verify_prehash(hash, &s).is_ok()),
            PublicKey::P521(key) => p521::ecdsa::Signature::from_der(signature)
                .is_ok_and(|s| key.verify_prehash(hash, &s).is_ok()),
            PublicKey::Other => false,
        }
    }
}

/// The extensions of a certificate that the rules of the PKI look at.
#[derive(Clone, Debug, Default)]
struct Extensions {
    has_basic_constraints: bool,
    basic_constraints_critical: bool,
    is_ca: bool,
    /// The path length constraint, -1 if there is none
    path_len: i64,
    subject_key_id_critical: bool,
    authority_key_id_critical: bool,
    /// The first byte of the key usage bit string, `None` if the certificate has no key usage extension
    key_usage: Option<u8>,
    /// The extended key usages, as ranges of the OIDs in the encoding
    ext_key_usage: Vec<Range<usize>>,
}

/// An X.509 certificate.
#[derive(Clone, Debug)]
pub struct Cert {
    /// The encoding of the certificate
    der: Vec<u8>,
    tbs: Range<usize>,
    pub version: u8,
    serial: Range<usize>,
    sig_oid: Range<usize>,
    signature: Range<usize>,
    /// The issuer and the subject, with their tags and lengths
    issuer: Range<usize>,
    subject: Range<usize>,
    pub not_before: i64,
    pub not_after: i64,
    key: PublicKey,
    subject_key_id: Range<usize>,
    authority_key_id: Range<usize>,
    ext: Extensions,
}

// The position of a slice in the buffer it is taken from.
fn range_in(base: &[u8], part: &[u8]) -> Range<usize> {
    if part.is_empty() {
        return 0..0;
    }
    let start = part.as_ptr() as usize - base.as_ptr() as usize;
    start..start + part.len()
}

fn parse_basic_constraints(value: &[u8], ext: &mut Extensions) -> DerResult<()> {
    let mut seq = Reader::new(value).sequence()?;
    ext.is_ca = seq.boolean_or(false)?;
    if !seq.is_empty() {
        ext.path_len = seq.integer()?;
        if ext.path_len < 0 {
            return Err(DerError);
        }
    }
    if seq.is_empty() { Ok(()) } else { Err(DerError) }
}

impl Cert {
    /// Parses a certificate from its DER encoding. Bytes after the certificate are ignored.
    pub fn parse(buf: &[u8]) -> DerResult<Cert> {
        let (_, _, element) = Reader::new(buf).any()?;
        let der = element.to_vec();
        Cert::parse_owned(der)
    }

    fn parse_owned(der: Vec<u8>) -> DerResult<Cert> {
        let d = der.as_slice();
        let mut outer = Reader::new(d).sequence()?;
        let (tbs_content, tbs) = outer.read_element(SEQUENCE)?;
        let (sig_oid, _) = outer.algorithm()?;
        let signature = outer.read(BIT_STRING)?;
        let (&unused, signature) = signature.split_first().ok_or(DerError)?;
        if unused != 0 || !outer.is_empty() {
            return Err(DerError);
        }

        let mut r = Reader::new(tbs_content);
        let version = match r.read_optional(CONTEXT_SPECIFIC | CONSTRUCTED)? {
            Some(v) => {
                let mut v = Reader::new(v);
                let version = v.integer()?;
                if !v.is_empty() || !(0..=2).contains(&version) {
                    return Err(DerError);
                }
                version as u8 + 1
            }
            None => 1,
        };
        let serial = r.read(der::INTEGER)?;
        let (tbs_sig_oid, _) = r.algorithm()?;
        if tbs_sig_oid != sig_oid {
            return Err(DerError);
        }
        let (_, issuer) = r.read_element(SEQUENCE)?;
        let mut validity = r.sequence()?;
        let not_before = validity.time()?;
        let not_after = validity.time()?;
        if !validity.is_empty() {
            return Err(DerError);
        }
        let (_, subject) = r.read_element(SEQUENCE)?;
        let spki = r.read(SEQUENCE)?;
        let key = PublicKey::parse(spki)?;

        // The unique identifiers are not used
        let _ = r.read_optional(CONTEXT_SPECIFIC | 1)?;
        let _ = r.read_optional(CONTEXT_SPECIFIC | 2)?;

        let mut ext = Extensions { path_len: -1, ..Default::default() };
        let mut subject_key_id: &[u8] = &[];
        let mut authority_key_id: &[u8] = &[];
        if let Some(extensions) = r.read_optional(CONTEXT_SPECIFIC | CONSTRUCTED | 3)? {
            if version != 3 {
                return Err(DerError);
            }
            let mut outer = Reader::new(extensions);
            let mut list = outer.sequence()?;
            if !outer.is_empty() {
                return Err(DerError);
            }
            let mut seen: Vec<&[u8]> = Vec::new();
            while !list.is_empty() {
                // Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE, extnValue }
                let mut e = list.sequence()?;
                let oid = e.oid()?;
                let critical = e.boolean_or(false)?;
                let value = e.read(OCTET_STRING)?;
                if !e.is_empty() || seen.contains(&oid) {
                    return Err(DerError);
                }
                seen.push(oid);

                match oid {
                    OID_BASIC_CONSTRAINTS => {
                        ext.has_basic_constraints = true;
                        ext.basic_constraints_critical = critical;
                        parse_basic_constraints(value, &mut ext)?;
                    }
                    OID_SUBJECT_KEY_IDENTIFIER => {
                        ext.subject_key_id_critical = critical;
                        subject_key_id = Reader::new(value).read(OCTET_STRING)?;
                    }
                    OID_AUTHORITY_KEY_IDENTIFIER => {
                        ext.authority_key_id_critical = critical;
                        let mut seq = Reader::new(value).sequence()?;
                        if let Some(id) = seq.read_optional(CONTEXT_SPECIFIC)? {
                            authority_key_id = id;
                        }
                    }
                    OID_KEY_USAGE => {
                        let bits = Reader::new(value).read(BIT_STRING)?;
                        if bits.is_empty() {
                            return Err(DerError);
                        }
                        ext.key_usage = Some(bits.get(1).copied().unwrap_or(0));
                    }
                    OID_EXT_KEY_USAGE => {
                        let mut seq = Reader::new(value).sequence()?;
                        while !seq.is_empty() {
                            ext.ext_key_usage.push(range_in(d, seq.oid()?));
                        }
                        if ext.ext_key_usage.is_empty() {
                            return Err(DerError);
                        }
                    }
                    OID_SUBJECT_ALT_NAME | OID_CERTIFICATE_POLICIES | OID_NS_CERT_TYPE => {}
                    // An extension that is not understood must not be critical
                    _ if critical => return Err(DerError),
                    _ => {}
                }
            }
        }
        if !r.is_empty() {
            return Err(DerError);
        }

        Ok(Cert {
            tbs: range_in(d, tbs),
            version,
            serial: range_in(d, serial),
            sig_oid: range_in(d, sig_oid),
            signature: range_in(d, signature),
            issuer: range_in(d, issuer),
            subject: range_in(d, subject),
            not_before,
            not_after,
            key,
            subject_key_id: range_in(d, subject_key_id),
            authority_key_id: range_in(d, authority_key_id),
            ext,
            der,
        })
    }

    /// The encoding of the certificate.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn serial(&self) -> &[u8] {
        &self.der[self.serial.clone()]
    }

    /// The issuer, with its tag and length.
    pub fn issuer_raw(&self) -> &[u8] {
        &self.der[self.issuer.clone()]
    }

    /// The subject, with its tag and length.
    pub fn subject_raw(&self) -> &[u8] {
        &self.der[self.subject.clone()]
    }

    pub fn subject_key_id(&self) -> &[u8] {
        &self.der[self.subject_key_id.clone()]
    }

    pub fn authority_key_id(&self) -> &[u8] {
        &self.der[self.authority_key_id.clone()]
    }

    fn sig_oid(&self) -> &[u8] {
        &self.der[self.sig_oid.clone()]
    }

    /// Whether the validity period of the certificate covers a period.
    pub fn covers(&self, not_before: i64, not_after: i64) -> bool {
        self.not_before <= not_before && not_after <= self.not_after
    }

    /// Whether the certificate is valid at a time.
    pub fn is_valid_at(&self, now: i64) -> bool {
        self.not_before <= now && now <= self.not_after
    }

    fn has_ext_key_usage(&self, oid: &[u8]) -> bool {
        self.ext.ext_key_usage.iter().any(|r| &self.der[r.clone()] == oid)
    }

    // Whether the certificate has a key usage extension that allows the usage
    fn has_key_usage(&self, usage: u8) -> bool {
        self.ext.key_usage.is_some_and(|ku| ku & usage == usage)
    }

    // Whether the certificate may sign certificates, if it has a key usage extension
    fn may_sign_certs(&self) -> bool {
        self.ext.key_usage.is_none_or(|ku| ku & KU_KEY_CERT_SIGN != 0)
    }

    /// The ISD-AS of the subject, `None` if it has none.
    pub fn subject_ia(&self) -> std::result::Result<Option<Ia>, DerError> {
        find_ia(self.subject_raw())
    }

    fn issuer_ia(&self) -> std::result::Result<Option<Ia>, DerError> {
        find_ia(self.issuer_raw())
    }

    // Whether the authority key ID is absent or the same as the subject key ID, as in a self-signed certificate
    fn has_own_or_no_authority_key_id(&self) -> bool {
        self.authority_key_id().is_empty() || self.authority_key_id() == self.subject_key_id()
    }

    // The rules for all certificates
    fn is_valid_general(&self) -> bool {
        self.version == 3
            && !self.serial().is_empty()
            && HashAlg::of_ecdsa(self.sig_oid()).is_some()
            && !self.subject_key_id().is_empty()
            && !self.ext.subject_key_id_critical
            && !self.ext.authority_key_id_critical
    }

    // The rules for root and CA certificates
    fn is_valid_ca_common(&self, path_len: i64) -> bool {
        self.has_key_usage(KU_KEY_CERT_SIGN)
            && !self.has_key_usage(KU_DIGITAL_SIGNATURE)
            && !self.has_ext_key_usage(OID_CLIENT_AUTH)
            && !self.has_ext_key_usage(OID_SERVER_AUTH)
            && self.ext.has_basic_constraints
            && self.ext.basic_constraints_critical
            && self.ext.is_ca
            && self.ext.path_len == path_len
            && matches!(self.subject_ia(), Ok(Some(_)))
            && matches!(self.issuer_ia(), Ok(Some(_)))
    }

    // The rules for sensitive and regular voting certificates
    fn is_valid_voting_common(&self) -> bool {
        self.has_own_or_no_authority_key_id()
            && !self.has_key_usage(KU_KEY_CERT_SIGN)
            && !self.has_key_usage(KU_DIGITAL_SIGNATURE)
            && self.has_ext_key_usage(OID_TIME_STAMPING)
            && !self.has_ext_key_usage(OID_CLIENT_AUTH)
            && !self.has_ext_key_usage(OID_SERVER_AUTH)
            && !(self.ext.has_basic_constraints && self.ext.is_ca)
            && self.subject_ia().is_ok()
            && self.issuer_ia().is_ok()
    }

    fn is_valid(&self, cert_type: CertType) -> bool {
        if !self.is_valid_general() {
            return false;
        }
        match cert_type {
            CertType::Sensitive => self.is_valid_voting_common() && !self.has_ext_key_usage(OID_SCION_KP_REGULAR),
            CertType::Regular => self.is_valid_voting_common() && !self.has_ext_key_usage(OID_SCION_KP_SENSITIVE),
            CertType::Root => self.is_valid_ca_common(1) && self.has_own_or_no_authority_key_id(),
            CertType::Ca => self.is_valid_ca_common(0) && !self.authority_key_id().is_empty(),
            CertType::As => {
                self.has_key_usage(KU_DIGITAL_SIGNATURE)
                    && !self.has_key_usage(KU_KEY_CERT_SIGN)
                    && !(self.ext.has_basic_constraints && self.ext.is_ca)
                    && matches!(self.subject_ia(), Ok(Some(_)))
                    && matches!(self.issuer_ia(), Ok(Some(_)))
                    && !self.authority_key_id().is_empty()
                    && self.has_ext_key_usage(OID_TIME_STAMPING)
            }
            CertType::Invalid => false,
        }
    }

    /// Classifies the certificate by its extended key usages and its key usages, and checks it against the rules of
    /// its type. Returns [`CertType::Invalid`] if it breaks a rule.
    pub fn classify(&self) -> CertType {
        let cert_type = if self.has_ext_key_usage(OID_SCION_KP_SENSITIVE) {
            CertType::Sensitive
        } else if self.has_ext_key_usage(OID_SCION_KP_REGULAR) {
            CertType::Regular
        } else if self.has_ext_key_usage(OID_SCION_KP_ROOT) {
            CertType::Root
        } else if self.has_key_usage(KU_KEY_CERT_SIGN) {
            CertType::Ca
        } else if self.has_key_usage(KU_DIGITAL_SIGNATURE) {
            CertType::As
        } else {
            return CertType::Invalid;
        };
        if self.is_valid(cert_type) { cert_type } else { CertType::Invalid }
    }

    /// Verifies an ECDSA signature over the concatenation of the parts with the key of the certificate. Returns
    /// [`Error::SignatureInvalid`] if the key is not an ECDSA key or the signature does not match.
    pub fn verify_signature(&self, hash: HashAlg, parts: &[&[u8]], signature: &[u8]) -> Result<()> {
        if self.key.verify_prehash(&hash.hash(parts), signature) { Ok(()) } else { Err(Error::SignatureInvalid) }
    }

    /// Whether the certificate was issued by another one: the names match, the issuer may sign certificates and its
    /// key verifies the signature of the certificate.
    pub fn is_issued_by(&self, issuer: &Cert) -> bool {
        let Some(hash) = HashAlg::of_ecdsa(self.sig_oid()) else {
            return false;
        };
        self.issuer_raw() == issuer.subject_raw()
            && issuer.may_sign_certs()
            && (issuer.version < 3 || (issuer.ext.has_basic_constraints && issuer.ext.is_ca))
            && issuer.key.verify_prehash(&hash.hash(&[&self.der[self.tbs.clone()]]), &self.der[self.signature.clone()])
    }

    /// The path length constraint of a CA certificate, `None` if it has none.
    pub fn path_len(&self) -> Option<i64> {
        (self.ext.path_len >= 0).then_some(self.ext.path_len)
    }
}

/// Finds the ISD-AS in a distinguished name (with its tag and length). It must be in its canonical form and must not
/// be a wildcard. Returns `None` if the name has none.
pub fn find_ia(name: &[u8]) -> std::result::Result<Option<Ia>, DerError> {
    let mut rdns = Reader::new(name).sequence()?;
    while !rdns.is_empty() {
        let mut set = Reader::new(rdns.read(der::SET)?);
        while !set.is_empty() {
            let mut atv = set.sequence()?;
            let oid = atv.oid()?;
            let (_, value, _) = atv.any()?;
            if oid != OID_SCION_IA {
                continue;
            }
            let s = std::str::from_utf8(value).map_err(|_| DerError)?;
            let ia = Ia::parse(s).map_err(|_| DerError)?;
            if ia.isd() == 0 || ia.asn() == 0 || ia.to_string() != s {
                return Err(DerError);
            }
            return Ok(Some(ia));
        }
    }
    Ok(None)
}

/// Decodes the content of a PEM block between a header and a footer line.
pub fn pem_decode(buf: &[u8], header: &str, footer: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(buf).ok()?;
    let start = text.find(header)? + header.len();
    let end = start + text[start..].find(footer)?;
    base64_decode(&text[start..end])
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits, mut padding) = (0u32, 0u32, 0usize);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding += 1;
                continue;
            }
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        if padding > 0 {
            return None;
        }
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if padding > 2 || out.is_empty() { None } else { Some(out) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVs\nbG8h").unwrap(), b"hello!");
        assert!(base64_decode("aGV*").is_none());
    }
}

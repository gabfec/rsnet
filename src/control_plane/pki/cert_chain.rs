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

//! The certificate chains of the ASes in the control-plane PKI of SCION, and the signatures of the control plane.
//! <https://docs.scion.org/en/latest/cryptography/certificates.html>

use super::cert::{Cert, CertType, HashAlg};
use super::trc::Trc;
use crate::error::{Error, Result};
use crate::ia::Ia;

/// The algorithms of the signatures of the control plane, with the values of `proto.crypto.v1.SignatureAlgorithm`.
pub const SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256: i32 = 1;
pub const SIGNATURE_ALGORITHM_ECDSA_WITH_SHA384: i32 = 2;
pub const SIGNATURE_ALGORITHM_ECDSA_WITH_SHA512: i32 = 3;

/// The certificate chain of an AS, which the AS signs its messages of the control plane with.
#[derive(Clone, Debug)]
pub struct CertChain {
    /// The AS certificate
    pub as_cert: Cert,
    /// The CA certificate that issued it
    pub ca_cert: Cert,
    /// The ISD-AS of the AS certificate
    pub ia: Ia,
}

impl CertChain {
    /// Parses a certificate chain from the DER encodings of its AS and CA certificates. Returns
    /// [`Error::CertInvalid`] if a certificate is malformed or breaks a rule of the PKI.
    pub fn parse(as_cert: &[u8], ca_cert: &[u8]) -> Result<CertChain> {
        let as_cert = Cert::parse(as_cert).map_err(|_| Error::CertInvalid)?;
        let ca_cert = Cert::parse(ca_cert).map_err(|_| Error::CertInvalid)?;
        if as_cert.classify() != CertType::As
            || ca_cert.classify() != CertType::Ca
            || !ca_cert.covers(as_cert.not_before, as_cert.not_after)
        {
            return Err(Error::CertInvalid);
        }
        let ia = match as_cert.subject_ia() {
            Ok(Some(ia)) => ia,
            _ => return Err(Error::CertInvalid),
        };
        Ok(CertChain { as_cert, ca_cert, ia })
    }

    /// Verifies the chain against a root certificate of a TRC of the ISD of the chain, at a time: the AS certificate
    /// was issued by the CA certificate, which was issued by a root certificate of the TRC, and all three are valid
    /// at the time. Returns [`Error::CertChainUnverified`] if the chain cannot be verified.
    pub fn verify(&self, trc: &Trc, now: i64) -> Result<()> {
        if self.ia.isd() != trc.isd || trc.roots.is_empty() {
            return Err(Error::CertChainUnverified);
        }

        let (as_cert, ca_cert) = (&self.as_cert, &self.ca_cert);
        // The CA certificate is the only certificate between the AS certificate and the root, which allows one
        let verified = as_cert.is_valid_at(now)
            && ca_cert.is_valid_at(now)
            && as_cert.is_issued_by(ca_cert)
            && ca_cert.path_len().is_none_or(|len| len >= 0)
            && trc.roots.iter().any(|root| {
                root.is_valid_at(now) && root.path_len().is_none_or(|len| len >= 1) && ca_cert.is_issued_by(root)
            });
        if verified { Ok(()) } else { Err(Error::CertChainUnverified) }
    }

    /// Verifies a signature with the key of the AS certificate. The signed message is the concatenation of the parts.
    /// Returns [`Error::SignatureInvalid`] if the signature does not match.
    pub fn verify_signature(&self, algorithm: i32, parts: &[&[u8]], signature: &[u8]) -> Result<()> {
        let hash = match algorithm {
            SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256 => HashAlg::Sha256,
            SIGNATURE_ALGORITHM_ECDSA_WITH_SHA384 => HashAlg::Sha384,
            SIGNATURE_ALGORITHM_ECDSA_WITH_SHA512 => HashAlg::Sha512,
            _ => return Err(Error::SignatureInvalid),
        };
        self.as_cert.verify_signature(hash, parts, signature)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // The fixtures come from the default topology of scion-testnet, generated on 2026-11-11 15:14:24: the TRCs of
    // ISD 1 and 2, the certificate chain of 1-ff00:0:133 and a message signed with the key of its AS certificate
    // (ECDSA with SHA-256). The AS certificate is valid until 2026-12-09 15:15:24, the other certificates and the TRCs
    // until 2028.

    // 2026-11-20
    pub const VALID_TIME: i64 = 1795132800;
    // 2026-12-10
    pub const EXPIRED_TIME: i64 = 1796860800;
    // 2026-11-11 15:00
    const EARLY_TIME: i64 = 1794409200;

    pub fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/testdata/pki/{}", env!("CARGO_MANIFEST_DIR"), name)).unwrap()
    }

    pub fn chain() -> CertChain {
        CertChain::parse(&fixture("ISD1-ASff00_0_133.as.crt"), &fixture("ISD1-ASff00_0_133.ca.crt")).unwrap()
    }

    #[test]
    fn cert_chain_parse() {
        assert_eq!(chain().ia, Ia(0x1ff0000000133));
    }

    #[test]
    fn cert_chain_parse_swapped() {
        assert_eq!(
            CertChain::parse(&fixture("ISD1-ASff00_0_133.ca.crt"), &fixture("ISD1-ASff00_0_133.as.crt")).unwrap_err(),
            Error::CertInvalid
        );
    }

    #[test]
    fn cert_chain_verify() {
        let trc = Trc::parse(&fixture("ISD1-B1-S1.trc")).unwrap();
        let chain = chain();
        assert_eq!(chain.verify(&trc, VALID_TIME), Ok(()));
        assert_eq!(chain.verify(&trc, EXPIRED_TIME), Err(Error::CertChainUnverified));
        assert_eq!(chain.verify(&trc, EARLY_TIME), Err(Error::CertChainUnverified));
    }

    #[test]
    fn cert_chain_verify_other_isd() {
        let trc = Trc::parse(&fixture("ISD2-B1-S1.trc")).unwrap();
        assert_eq!(chain().verify(&trc, VALID_TIME), Err(Error::CertChainUnverified));
    }

    // The message is signed in two parts, as a signature of the control plane covers the signed message and the data
    // that is associated with it.
    #[test]
    fn cert_chain_verify_signature() {
        let message = fixture("message");
        let signature = fixture("message.sig");
        assert_eq!(
            chain().verify_signature(SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256, &[&message[..5], &message[5..]], &signature),
            Ok(())
        );
    }

    #[test]
    fn cert_chain_verify_signature_other_message() {
        let message = fixture("message");
        let signature = fixture("message.sig");
        assert_eq!(
            chain().verify_signature(SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256, &[&message[..message.len() - 1]], &signature),
            Err(Error::SignatureInvalid)
        );
    }

    #[test]
    fn cert_chain_verify_signature_other_algorithm() {
        let message = fixture("message");
        let signature = fixture("message.sig");
        assert_eq!(
            chain().verify_signature(SIGNATURE_ALGORITHM_ECDSA_WITH_SHA384, &[&message], &signature),
            Err(Error::SignatureInvalid)
        );
    }
}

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

//! The TRCs (trust root configurations) of the control-plane PKI of SCION.
//! <https://docs.scion.org/en/latest/cryptography/trc.html>

use super::cert::{Cert, CertType, HashAlg};
use super::der::{CONSTRUCTED, CONTEXT_SPECIFIC, DerError, DerResult, GENERALIZED_TIME, OCTET_STRING, Reader, SEQUENCE, SET};
use crate::error::{Error, Result};

// The OIDs of the content types of CMS, see RFC 5652
const OID_CMS_DATA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
const OID_CMS_SIGNED_DATA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
// The OID of the message digest attribute of a CMS signer info, see RFC 5652
const OID_PKCS9_MESSAGE_DIGEST: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x04";

/// A TRC (trust root configuration) of an ISD. It holds the root certificates that the certificate chains of the
/// ASes of the ISD are verified against.
#[derive(Clone, Debug)]
pub struct Trc {
    pub isd: u16,
    pub base: u64,
    pub serial: u64,
    pub not_before: i64,
    pub not_after: i64,
    /// The time in seconds after `not_before` during which the previous TRC is still valid, 0 for a base TRC
    pub grace_period: u32,
    pub no_trust_reset: bool,
    pub quorum: u8,
    pub roots: Vec<Cert>,
    /// The encoding of the TRC, which a TRC update is verified with
    der: Vec<u8>,
}

/// The parts of a TRC that a TRC update is verified with, which point into the encoding of the TRC.
struct Contents<'a> {
    /// The payload, which the signatures of the TRC sign
    payload: &'a [u8],
    /// The content of the votes, a sequence of integers
    votes: &'a [u8],
    /// The core ASes and the authoritative ASes, with their tags and lengths
    core_ases: &'a [u8],
    authoritative_ases: &'a [u8],
    /// The content of the certificates, a sequence of certificates
    certs: &'a [u8],
    /// The content of the signer infos, a set of signer infos
    signer_infos: &'a [u8],
}

/// The fields of a TRC that its payload has.
#[derive(Default)]
struct Payload {
    isd: u16,
    base: u64,
    serial: u64,
    not_before: i64,
    not_after: i64,
    grace_period: u32,
    no_trust_reset: bool,
    quorum: u8,
}

fn invalid(_: DerError) -> Error {
    Error::TrcInvalid
}

// Parses a sequence of certificates, in their order
fn parse_certificates(buf: &[u8]) -> Result<Vec<Cert>> {
    let mut r = Reader::new(buf);
    let mut certs = Vec::new();
    while !r.is_empty() {
        let (_, _, element) = r.any().map_err(invalid)?;
        certs.push(Cert::parse(element).map_err(invalid)?);
    }
    Ok(certs)
}

// Reads the payload of a TRC, see https://docs.scion.org/en/latest/cryptography/trc.html#trc-format
fn parse_payload<'a>(payload: &'a [u8], contents: &mut Contents<'a>) -> DerResult<Payload> {
    let mut outer = Reader::new(payload);
    let mut p = outer.sequence()?;
    if !outer.is_empty() || p.integer()? != 0 {
        return Err(DerError);
    }

    // iD ::= SEQUENCE { iSD INTEGER, serialNumber INTEGER, baseNumber INTEGER }
    let mut id = p.sequence()?;
    let (isd, serial, base) = (id.integer()?, id.integer()?, id.integer()?);
    if !(1..=i64::from(u16::MAX)).contains(&isd) || base < 1 || serial < base {
        return Err(DerError);
    }

    // validity ::= SEQUENCE { notBefore GeneralizedTime, notAfter GeneralizedTime }
    let mut validity = p.sequence()?;
    if validity.peek_tag() != Some(GENERALIZED_TIME) {
        return Err(DerError);
    }
    let not_before = validity.time()?;
    if validity.peek_tag() != Some(GENERALIZED_TIME) {
        return Err(DerError);
    }
    let not_after = validity.time()?;
    if not_after <= not_before {
        return Err(DerError);
    }

    let grace_period = p.integer()?;
    if !(0..=i64::from(u32::MAX)).contains(&grace_period) {
        return Err(DerError);
    }
    let no_trust_reset = p.boolean()?;

    // votes ::= SEQUENCE OF INTEGER
    contents.votes = p.read(SEQUENCE)?;

    // A base TRC has no predecessor to vote on or to stay valid after it
    if base == serial && (grace_period != 0 || !contents.votes.is_empty()) {
        return Err(DerError);
    }

    let quorum = p.integer()?;
    if !(1..=i64::from(u8::MAX)).contains(&quorum) {
        return Err(DerError);
    }

    // coreASes and authoritativeASes, followed by the description
    contents.core_ases = p.any()?.2;
    contents.authoritative_ases = p.any()?.2;
    p.any()?;

    // certificates ::= SEQUENCE OF Certificate
    contents.certs = p.read(SEQUENCE)?;
    if !p.is_empty() {
        return Err(DerError);
    }

    Ok(Payload {
        isd: isd as u16,
        base: base as u64,
        serial: serial as u64,
        not_before,
        not_after,
        grace_period: grace_period as u32,
        no_trust_reset,
        quorum: quorum as u8,
    })
}

// Reads a TRC, a CMS signed message, see RFC 5652
fn parse_signed(der: &[u8]) -> DerResult<(Payload, Contents<'_>)> {
    // ContentInfo ::= SEQUENCE { contentType OBJECT IDENTIFIER, content [0] EXPLICIT SignedData }
    let mut outer = Reader::new(der);
    let mut info = outer.sequence()?;
    if !outer.is_empty() || info.oid()? != OID_CMS_SIGNED_DATA {
        return Err(DerError);
    }
    let mut content = Reader::new(info.read(CONTEXT_SPECIFIC | CONSTRUCTED)?);

    // SignedData ::= SEQUENCE { version INTEGER, digestAlgorithms SET, encapContentInfo EncapsulatedContentInfo,
    // certificates [0] IMPLICIT OPTIONAL, crls [1] IMPLICIT OPTIONAL, signerInfos SET OF SignerInfo }
    let mut signed = content.sequence()?;
    if signed.integer()? != 1 {
        return Err(DerError);
    }
    signed.any()?;

    // EncapsulatedContentInfo ::= SEQUENCE { eContentType OBJECT IDENTIFIER, eContent [0] EXPLICIT OCTET STRING }
    let mut encap = signed.sequence()?;
    if encap.oid()? != OID_CMS_DATA {
        return Err(DerError);
    }
    let payload = Reader::new(encap.read(CONTEXT_SPECIFIC | CONSTRUCTED)?).read(OCTET_STRING)?;

    // The certificates and CRLs of the signed message are not used, the certificates are in the payload
    while matches!(signed.peek_tag(), Some(t) if t == CONTEXT_SPECIFIC | CONSTRUCTED || t == CONTEXT_SPECIFIC | CONSTRUCTED | 1)
    {
        signed.any()?;
    }
    let signer_infos = signed.read(SET)?;

    let mut contents =
        Contents { payload, votes: &[], core_ases: &[], authoritative_ases: &[], certs: &[], signer_infos };
    let fields = parse_payload(payload, &mut contents)?;
    Ok((fields, contents))
}

impl Trc {
    /// Parses a TRC from its DER encoding, a CMS signed message. The signatures of the TRC are not verified, so the
    /// TRC must come from a trusted source. Returns [`Error::TrcInvalid`] if the TRC is malformed or breaks a rule of
    /// the PKI.
    pub fn parse(buf: &[u8]) -> Result<Trc> {
        let der = buf.to_vec();
        let (fields, contents) = parse_signed(&der).map_err(invalid)?;
        let certs = parse_certificates(contents.certs)?;

        let mut num_sensitive = 0usize;
        let mut num_regular = 0usize;
        let mut roots = Vec::new();
        for (i, cert) in certs.iter().enumerate() {
            // The certificates are for the ISD of the TRC and are valid for as long as the TRC
            match cert.subject_ia() {
                Err(_) => return Err(Error::TrcInvalid),
                Ok(Some(ia)) if ia.isd() != fields.isd => return Err(Error::TrcInvalid),
                _ => {}
            }
            if !cert.covers(fields.not_before, fields.not_after) {
                return Err(Error::TrcInvalid);
            }

            let cert_type = cert.classify();
            match cert_type {
                CertType::Sensitive => num_sensitive += 1,
                CertType::Regular => num_regular += 1,
                CertType::Root => {}
                _ => return Err(Error::TrcInvalid),
            }

            // A certificate is identified by its issuer and serial number, and among the certificates of its type by
            // its subject
            for other in &certs[i + 1..] {
                if (cert.issuer_raw() == other.issuer_raw() && cert.serial() == other.serial())
                    || (cert.subject_raw() == other.subject_raw() && other.classify() == cert_type)
                {
                    return Err(Error::TrcInvalid);
                }
            }

            if cert_type == CertType::Root {
                roots.push(cert.clone());
            }
        }

        if num_sensitive < usize::from(fields.quorum) || num_regular < usize::from(fields.quorum) {
            return Err(Error::TrcInvalid);
        }

        Ok(Trc {
            isd: fields.isd,
            base: fields.base,
            serial: fields.serial,
            not_before: fields.not_before,
            not_after: fields.not_after,
            grace_period: fields.grace_period,
            no_trust_reset: fields.no_trust_reset,
            quorum: fields.quorum,
            roots,
            der: Vec::new(),
        }
        .with_der(der))
    }

    fn with_der(mut self, der: Vec<u8>) -> Trc {
        self.der = der;
        self
    }

    /// Verifies that the TRC is an update of its predecessor: it follows the rules of a regular or a sensitive update,
    /// and the voters of the predecessor voted for it with their signatures. Returns [`Error::TrcInvalid`] if it is
    /// not.
    pub fn verify_update(&self, predecessor: &Trc) -> Result<()> {
        if self.isd != predecessor.isd
            || self.base != predecessor.base
            || self.serial != predecessor.serial + 1
            || self.no_trust_reset != predecessor.no_trust_reset
        {
            return Err(Error::TrcInvalid);
        }

        let next = UpdatePart::parse(self)?;
        let pred = UpdatePart::parse(predecessor)?;

        if next.votes.len() < usize::from(predecessor.quorum) {
            return Err(Error::TrcInvalid);
        }

        // The votes of a regular update are cast by regular voters, the ones of a sensitive update by sensitive voters
        let first_voter = pred.cert_at(next.votes[0]);
        let is_regular = first_voter.is_some_and(|c| c.classify() == CertType::Regular);
        let voter_type = if is_regular { CertType::Regular } else { CertType::Sensitive };

        if is_regular {
            verify_regular_update(&next, &pred, self, predecessor)?;
        }

        for &vote in &next.votes {
            let voter = pred.cert_at(vote).ok_or(Error::TrcInvalid)?;
            if voter.classify() != voter_type {
                return Err(Error::TrcInvalid);
            }
            verify_signed_by(&next.contents, voter)?;
        }

        // The voters that the predecessor does not have prove that they hold their keys
        for cert in &next.certs {
            let cert_type = cert.classify();
            if cert_type != CertType::Sensitive && cert_type != CertType::Regular {
                continue;
            }
            let unchanged = find_by_subject(&pred.certs, cert_type, cert).is_some_and(|i| pred.certs[i].der() == cert.der());
            if !unchanged {
                verify_signed_by(&next.contents, cert)?;
            }
        }

        Ok(())
    }
}

/// The parsed parts of a TRC that a TRC update is verified with.
struct UpdatePart<'a> {
    contents: Contents<'a>,
    certs: Vec<Cert>,
    /// The indices of the certificates of the predecessor that voted for the TRC
    votes: Vec<i64>,
}

impl<'a> UpdatePart<'a> {
    fn parse(trc: &'a Trc) -> Result<UpdatePart<'a>> {
        // The parts of the TRC that it does not keep are read from its encoding again, which was parsed before
        let (_, contents) = parse_signed(&trc.der).map_err(invalid)?;
        let certs = parse_certificates(contents.certs)?;

        // votes ::= SEQUENCE OF INTEGER, each the index of a certificate in the predecessor
        let mut r = Reader::new(contents.votes);
        let mut votes: Vec<i64> = Vec::new();
        while !r.is_empty() {
            let vote = r.integer().map_err(invalid)?;
            if votes.contains(&vote) {
                return Err(Error::TrcInvalid);
            }
            votes.push(vote);
        }
        Ok(UpdatePart { contents, certs, votes })
    }

    fn cert_at(&self, index: i64) -> Option<&Cert> {
        usize::try_from(index).ok().and_then(|i| self.certs.get(i))
    }
}

fn count_certs(certs: &[Cert], cert_type: CertType) -> usize {
    certs.iter().filter(|c| c.classify() == cert_type).count()
}

// Finds the certificate of a type with the subject of a certificate
fn find_by_subject(certs: &[Cert], cert_type: CertType, cert: &Cert) -> Option<usize> {
    certs.iter().position(|c| c.subject_raw() == cert.subject_raw() && c.classify() == cert_type)
}

/// Checks the rules of a regular update: it changes only the certificates of the root and of the regular voters,
/// which must vote or acknowledge the update with the certificate of the predecessor, and the votes are cast by
/// regular voters.
fn verify_regular_update(next: &UpdatePart<'_>, pred: &UpdatePart<'_>, trc: &Trc, predecessor: &Trc) -> Result<()> {
    if trc.quorum != predecessor.quorum
        || next.contents.core_ases != pred.contents.core_ases
        || next.contents.authoritative_ases != pred.contents.authoritative_ases
    {
        return Err(Error::TrcInvalid);
    }

    for cert_type in [CertType::Sensitive, CertType::Root, CertType::Regular] {
        if count_certs(&next.certs, cert_type) != count_certs(&pred.certs, cert_type) {
            return Err(Error::TrcInvalid);
        }
    }

    for cert in &next.certs {
        let cert_type = cert.classify();
        let pred_index = find_by_subject(&pred.certs, cert_type, cert).ok_or(Error::TrcInvalid)?;
        let pred_cert = &pred.certs[pred_index];
        if cert.der() == pred_cert.der() {
            continue;
        }
        match cert_type {
            CertType::Sensitive => return Err(Error::TrcInvalid),
            // A changed root certificate acknowledges the update with its certificate of the predecessor
            CertType::Root => verify_signed_by(&next.contents, pred_cert)?,
            // A changed regular voting certificate votes with its certificate of the predecessor
            _ => {
                if !next.votes.contains(&(pred_index as i64)) {
                    return Err(Error::TrcInvalid);
                }
            }
        }
    }
    Ok(())
}

/// A signer info of a CMS signed message, see RFC 5652, section 5.3.
struct SignerInfo<'a> {
    /// The signer is identified by the issuer and serial number of its certificate (version 1) or by its subject key
    /// ID (version 3)
    version: i64,
    issuer: &'a [u8],
    serial: &'a [u8],
    subject_key_id: &'a [u8],
    digest_algorithm: &'a [u8],
    /// The signed attributes, with their tag and length, and the message digest among them
    signed_attrs: &'a [u8],
    message_digest: &'a [u8],
    signature_algorithm: &'a [u8],
    signature: &'a [u8],
}

// Finds the message digest attribute among the signed attributes, of which there must be exactly one
fn find_message_digest(attrs: &[u8]) -> DerResult<&[u8]> {
    let mut r = Reader::new(attrs);
    let mut found = None;
    while !r.is_empty() {
        // Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF AttributeValue }
        let mut attr = r.sequence()?;
        if attr.oid()? == OID_PKCS9_MESSAGE_DIGEST {
            let mut values = Reader::new(attr.read(SET)?);
            let digest = values.read(OCTET_STRING)?;
            if found.is_some() || !values.is_empty() || !attr.is_empty() {
                return Err(DerError);
            }
            found = Some(digest);
        }
    }
    found.ok_or(DerError)
}

// SignerInfo ::= SEQUENCE { version CMSVersion, sid SignerIdentifier, digestAlgorithm DigestAlgorithmIdentifier,
// signedAttrs [0] IMPLICIT SignedAttributes, signatureAlgorithm SignatureAlgorithmIdentifier,
// signature SignatureValue, unsignedAttrs [1] IMPLICIT UnsignedAttributes OPTIONAL }
fn parse_signer_info<'a>(r: &mut Reader<'a>) -> DerResult<SignerInfo<'a>> {
    let mut si = r.sequence()?;
    let version = si.integer()?;
    let (mut issuer, mut serial, mut subject_key_id): (&[u8], &[u8], &[u8]) = (&[], &[], &[]);
    match version {
        1 => {
            // IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber CertificateSerialNumber }
            let mut sid = si.sequence()?;
            issuer = sid.any()?.2;
            serial = sid.read(super::der::INTEGER)?;
            if !sid.is_empty() {
                return Err(DerError);
            }
        }
        // SubjectKeyIdentifier [0] IMPLICIT OCTET STRING
        3 => subject_key_id = si.read(CONTEXT_SPECIFIC)?,
        _ => return Err(DerError),
    }
    let (digest_algorithm, _) = si.algorithm()?;

    // The signature signs the signed attributes, which hold the message digest of the content
    let (attrs, signed_attrs) = si.read_element(CONTEXT_SPECIFIC | CONSTRUCTED)?;
    let message_digest = find_message_digest(attrs)?;

    let (signature_algorithm, _) = si.algorithm()?;
    let signature = si.read(OCTET_STRING)?;
    // The unsigned attributes are not used
    Ok(SignerInfo {
        version,
        issuer,
        serial,
        subject_key_id,
        digest_algorithm,
        signed_attrs,
        message_digest,
        signature_algorithm,
        signature,
    })
}

fn is_signer(si: &SignerInfo<'_>, cert: &Cert) -> bool {
    if si.version == 1 {
        si.issuer == cert.issuer_raw() && si.serial == cert.serial()
    } else {
        si.subject_key_id == cert.subject_key_id()
    }
}

// Verifies the signature of a signer info over a payload with the key of a certificate
fn verify_signer_info(si: &SignerInfo<'_>, cert: &Cert, payload: &[u8]) -> Result<()> {
    let (Some(digest_alg), Some(signature_alg)) =
        (HashAlg::of_digest(si.digest_algorithm), HashAlg::of_ecdsa(si.signature_algorithm))
    else {
        return Err(Error::TrcInvalid);
    };
    if digest_alg.hash(&[payload]) != si.message_digest {
        return Err(Error::TrcInvalid);
    }
    // The signed attributes are signed with the tag of a SET instead of their implicit tag
    cert.verify_signature(signature_alg, &[&[SET], &si.signed_attrs[1..]], si.signature)
        .map_err(|_| Error::TrcInvalid)
}

// Verifies that a certificate signed a TRC: a signer info of the TRC is of the certificate, and all of them verify
fn verify_signed_by(contents: &Contents<'_>, cert: &Cert) -> Result<()> {
    let mut r = Reader::new(contents.signer_infos);
    let mut signed_by = false;
    while !r.is_empty() {
        let si = parse_signer_info(&mut r).map_err(invalid)?;
        if !is_signer(&si, cert) {
            continue;
        }
        verify_signer_info(&si, cert, contents.payload)?;
        signed_by = true;
    }
    if signed_by { Ok(()) } else { Err(Error::TrcInvalid) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::pki::cert_chain::tests::fixture;

    // The TRC updates come from a test ISD with the core ASes 1-ff00:0:110 and 1-ff00:0:120, generated with scion-pki
    // testcrypto and updated with its scenarios: S2 is a regular update that changes the root and regular voting
    // certificates, S3 a regular update that changes none, and S4 a sensitive update that changes all of them. The
    // other updates are signed and combined with scion-pki trc: S2 without the acknowledgments of the changed root
    // certificates, and S4 with the vote of only one of the two sensitive voters that it lists.

    fn trc(name: &str) -> Trc {
        Trc::parse(&fixture(name)).unwrap()
    }

    #[test]
    fn trc_parse() {
        let trc = trc("ISD1-B1-S1.trc");
        assert_eq!(trc.isd, 1);
        assert_eq!(trc.base, 1);
        assert_eq!(trc.serial, 1);
        assert_eq!(trc.not_before, 1794410064); // 2026-11-11 15:14:24
        assert_eq!(trc.not_after, 1833290064); // 2028-02-04 15:14:24
        assert_eq!(trc.grace_period, 0);
        assert!(!trc.no_trust_reset);
        assert_eq!(trc.quorum, 2);
        // The root certificates of the core ASes 1-ff00:0:110, 1-ff00:0:120 and 1-ff00:0:130
        assert_eq!(trc.roots.len(), 3);
    }

    #[test]
    fn trc_parse_truncated() {
        let data = fixture("ISD1-B1-S1.trc");
        assert_eq!(Trc::parse(&data[..data.len() - 1]).unwrap_err(), Error::TrcInvalid);
    }

    #[test]
    fn trc_parse_certificate() {
        assert_eq!(Trc::parse(&fixture("ISD1-ASff00_0_133.as.crt")).unwrap_err(), Error::TrcInvalid);
    }

    #[test]
    fn trc_verify_update_regular() {
        let (s1, s2, s3) = (trc("updates/ISD1-B1-S1.trc"), trc("updates/ISD1-B1-S2.trc"), trc("updates/ISD1-B1-S3.trc"));
        assert_eq!(s2.verify_update(&s1), Ok(()));
        assert_eq!(s3.verify_update(&s2), Ok(()));
    }

    #[test]
    fn trc_verify_update_sensitive() {
        let (s3, s4) = (trc("updates/ISD1-B1-S3.trc"), trc("updates/ISD1-B1-S4.trc"));
        assert_eq!(s4.verify_update(&s3), Ok(()));
    }

    #[test]
    fn trc_verify_update_not_successor() {
        let (s1, s2, s3) = (trc("updates/ISD1-B1-S1.trc"), trc("updates/ISD1-B1-S2.trc"), trc("updates/ISD1-B1-S3.trc"));
        let other_isd = trc("ISD2-B1-S1.trc");
        assert_eq!(s3.verify_update(&s1), Err(Error::TrcInvalid));
        assert_eq!(s1.verify_update(&s2), Err(Error::TrcInvalid));
        assert_eq!(s2.verify_update(&other_isd), Err(Error::TrcInvalid));
    }

    #[test]
    fn trc_verify_update_missing_root_ack() {
        let (s1, s2) = (trc("updates/ISD1-B1-S1.trc"), trc("updates/ISD1-B1-S2.no-root-ack.trc"));
        assert_eq!(s2.verify_update(&s1), Err(Error::TrcInvalid));
    }

    #[test]
    fn trc_verify_update_missing_vote() {
        let (s3, s4) = (trc("updates/ISD1-B1-S3.trc"), trc("updates/ISD1-B1-S4.one-vote.trc"));
        assert_eq!(s4.verify_update(&s3), Err(Error::TrcInvalid));
    }

    // The last byte of the TRC is the last byte of the signature of its last signer
    #[test]
    fn trc_verify_update_invalid_signature() {
        let mut tampered = fixture("updates/ISD1-B1-S2.trc");
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        let s1 = trc("updates/ISD1-B1-S1.trc");
        let s2 = Trc::parse(&tampered).unwrap();
        assert_eq!(s2.verify_update(&s1), Err(Error::TrcInvalid));
    }
}

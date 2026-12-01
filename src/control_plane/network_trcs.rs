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

//! The TRCs of a network, and the certificate chains that are verified against them.

use prost::Message;

use crate::control_plane::grpc;
use crate::control_plane::network::Network;
use crate::control_plane::pki::cert::pem_decode;
use crate::control_plane::pki::cert_chain::CertChain;
use crate::control_plane::pki::trc::Trc;
use crate::control_plane::proto;
use crate::error::{Error, Result};
use crate::ia::Ia;

const CHAINS_PATH: &str = "/proto.control_plane.v1.TrustMaterialService/Chains";
const TRC_PATH: &str = "/proto.control_plane.v1.TrustMaterialService/TRC";

const TRC_FILE_EXTENSION: &str = ".trc";
const PEM_TRC_HEADER: &str = "-----BEGIN TRC-----";
const PEM_TRC_FOOTER: &str = "-----END TRC-----";

/// The current time in seconds since 1970-01-01.
pub(crate) fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

// Parses a TRC in PEM or DER encoding
fn parse_trc_file(buf: &[u8]) -> Result<Trc> {
    if !buf.starts_with(PEM_TRC_HEADER.as_bytes()) {
        return Trc::parse(buf);
    }
    let der = pem_decode(buf, PEM_TRC_HEADER, PEM_TRC_FOOTER).ok_or(Error::TrcInvalid)?;
    Trc::parse(&der)
}

fn find_trc(trcs: &[Trc], isd: u16, base: u64, serial: u64) -> Option<&Trc> {
    trcs.iter().find(|t| t.isd == isd && t.base == base && t.serial == serial)
}

// The TRC of an ISD with the highest base number, and of those the one with the highest serial number
fn find_latest_trc(trcs: &[Trc], isd: u16) -> Option<&Trc> {
    trcs.iter().filter(|t| t.isd == isd).max_by_key(|t| (t.base, t.serial))
}

// Verifies a chain against the active TRCs
fn verify_chain(trcs: &[Trc], chain: &CertChain, now: i64) -> Result<()> {
    let latest = match find_latest_trc(trcs, chain.ia.isd()) {
        Some(t) if t.not_before <= now && now <= t.not_after => t,
        _ => return Err(Error::CertChainUnverified),
    };
    let result = chain.verify(latest, now);
    if result != Err(Error::CertChainUnverified) {
        return result;
    }

    // In the grace period of a TRC, the chains that the TRC before it verifies are still valid
    let in_grace_period = latest.base != latest.serial && now <= latest.not_before + i64::from(latest.grace_period);
    match find_trc(trcs, latest.isd, latest.base, latest.serial - 1) {
        Some(previous) if in_grace_period => chain.verify(previous, now),
        _ => result,
    }
}

// Sends a request to the control service and decodes its answer
fn call<R: Message + Default>(network: &Network, path: &str, request: &impl Message) -> Result<R> {
    let response = grpc::unary_call(network.topology.cs_addr, path, &request.encode_to_vec())?;
    match response.status {
        Some(0) => R::decode(response.message.as_slice()).map_err(|_| Error::ControlServiceResponseInvalid),
        None => Err(Error::ControlServiceRequestFail),
        Some(_) => Err(Error::ControlServiceError),
    }
}

impl Network {
    /// Loads the TRCs of a directory into the network: its files with the extension `.trc`, in PEM or DER encoding,
    /// as the SCION daemon loads them from `/etc/scion/certs`. The TRCs are the roots of trust of the control plane,
    /// the certificate chains of the ASes are verified against them. A network with TRCs leaves out the path segments
    /// that cannot be verified, a network without TRCs uses the path segments unverified, with a warning.
    ///
    /// The signatures of the TRCs are not verified, so the directory must come from a trusted source. TRCs that are
    /// not valid yet are ignored. The network fetches the updates of the TRCs from the control service as it needs
    /// them, and verifies them against the TRCs that it has.
    pub fn load_trcs(&self, dir: &str) -> Result<()> {
        let entries = std::fs::read_dir(dir).map_err(|_| Error::FileNotFound)?;
        for entry in entries {
            let entry = entry.map_err(|_| Error::FileNotFound)?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.len() <= TRC_FILE_EXTENSION.len() || !name.ends_with(TRC_FILE_EXTENSION) {
                continue;
            }
            let buf = std::fs::read(entry.path()).map_err(|_| Error::FileNotFound)?;
            let trc = parse_trc_file(&buf)?;

            // A TRC that is not valid yet cannot have signed anything
            if now() < trc.not_before {
                continue;
            }

            // A TRC that the network has is not loaded again
            let mut trcs = self.trcs.lock().unwrap_or_else(|e| e.into_inner());
            if find_trc(&trcs, trc.isd, trc.base, trc.serial).is_none() {
                trcs.push(trc);
            }
        }
        Ok(())
    }

    /// Whether the network has a TRC to verify the control plane with.
    pub fn has_trcs(&self) -> bool {
        !self.trcs.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    /// The number of TRCs of the network.
    pub fn num_trcs(&self) -> usize {
        self.trcs.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Verifies a certificate chain against the TRCs of its ISD that are active at a time: the latest TRC, and in its
    /// grace period the TRC before it. Returns [`Error::CertChainUnverified`] if the chain cannot be verified, also if
    /// the network has no active TRC of the ISD.
    pub fn verify_chain(&self, chain: &CertChain, now: i64) -> Result<()> {
        verify_chain(&self.trcs.lock().unwrap_or_else(|e| e.into_inner()), chain, now)
    }

    /// Fetches the certificate chains of an AS with a subject key ID from the control service, and returns the first
    /// one that the network verifies at a time. Returns [`Error::CertChainUnverified`] if none of them can be
    /// verified.
    pub fn fetch_chain(&self, ia: Ia, subject_key_id: &[u8], now: i64) -> Result<CertChain> {
        let request = proto::ChainsRequest {
            isd_as: ia.0,
            subject_key_id: subject_key_id.to_vec(),
            date: Some(proto::Timestamp { seconds: now, nanos: 0 }),
        };
        let response: proto::ChainsResponse = call(self, CHAINS_PATH, &request)?;
        response
            .chains
            .iter()
            .filter_map(|c| CertChain::parse(&c.as_cert, &c.ca_cert).ok())
            .find(|chain| {
                chain.ia == ia && chain.as_cert.subject_key_id() == subject_key_id && self.verify_chain(chain, now).is_ok()
            })
            .ok_or(Error::CertChainUnverified)
    }

    // Fetches a TRC from the control service
    fn fetch_trc(&self, isd: u16, base: u64, serial: u64) -> Result<Trc> {
        let request = proto::TrcRequest { isd: u32::from(isd), base_number: base, serial };
        let response: proto::TrcResponse = call(self, TRC_PATH, &request)?;
        // The control service answers with an empty TRC if it does not have the TRC
        if response.trc.is_empty() {
            return Err(Error::TrcInvalid);
        }
        let trc = Trc::parse(&response.trc)?;
        if trc.isd != isd || trc.base != base || trc.serial != serial {
            return Err(Error::TrcInvalid);
        }
        Ok(trc)
    }

    /// Updates the TRCs of an ISD up to a TRC, as far as the network does not have it: fetches the TRCs after the
    /// latest TRC of the ISD from the control service, and adds each that is valid at a time and an update of the TRC
    /// before it. Returns [`Error::TrcInvalid`] if a TRC is not such an update, also if the network has no TRC of the
    /// ISD with the same base number.
    pub fn update_trcs(&self, isd: u16, base: u64, serial: u64, now: i64) -> Result<()> {
        let latest = {
            let trcs = self.trcs.lock().unwrap_or_else(|e| e.into_inner());
            find_latest_trc(&trcs, isd).map(|t| (t.base, t.serial))
        };

        // A new base TRC resets the trust in an ISD, it is not an update of the TRCs that the network has
        let latest_serial = match latest {
            Some((latest_base, latest_serial)) if latest_base == base => latest_serial,
            _ => return Err(Error::TrcInvalid),
        };

        for next_serial in latest_serial + 1..=serial {
            // The TRCs are not locked while the TRC is fetched, the TRC is verified with them locked
            let trc = self.fetch_trc(isd, base, next_serial)?;

            // A TRC that is not valid yet cannot have signed anything
            if now < trc.not_before {
                return Err(Error::TrcInvalid);
            }

            let mut trcs = self.trcs.lock().unwrap_or_else(|e| e.into_inner());
            // Another thread may have added the TRC in the meantime
            if find_trc(&trcs, trc.isd, trc.base, trc.serial).is_some() {
                continue;
            }
            let predecessor = find_trc(&trcs, trc.isd, trc.base, trc.serial - 1).ok_or(Error::TrcInvalid)?;
            trc.verify_update(predecessor)?;
            trcs.push(trc);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::control_plane::pki::cert_chain::tests::{EXPIRED_TIME, VALID_TIME, chain, fixture};
    use crate::control_plane::pki::cert_chain::{CertChain, SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256};
    use crate::control_plane::topology::Topology;

    // The TRCs are the ones of the test fixtures of testdata/pki, ISD 1 in PEM and ISD 2 in DER. The directory also has
    // a certificate, which is not loaded as it is not a .trc file.
    fn trc_dir(name: &str) -> String {
        format!("{}/tests/testdata/{}", env!("CARGO_MANIFEST_DIR"), name)
    }

    fn network() -> Network {
        Network::new(Arc::new(Topology::from_file(&trc_dir("minimal.json")).unwrap()))
    }

    #[test]
    fn load_trcs() {
        let net = network();
        assert_eq!(net.load_trcs(&trc_dir("trcs")), Ok(()));
        let trcs = net.trcs.lock().unwrap();
        assert_eq!(trcs.len(), 2);
        assert_eq!(trcs[0].isd + trcs[1].isd, 1 + 2);
    }

    #[test]
    fn load_trcs_twice() {
        let net = network();
        assert_eq!(net.load_trcs(&trc_dir("trcs")), Ok(()));
        assert_eq!(net.load_trcs(&trc_dir("trcs")), Ok(()));
        assert_eq!(net.num_trcs(), 2);
    }

    #[test]
    fn load_trcs_missing_dir() {
        let net = network();
        assert_eq!(net.load_trcs(&trc_dir("missing")), Err(Error::FileNotFound));
        assert!(!net.has_trcs());
    }

    #[test]
    fn load_trcs_invalid() {
        let net = network();
        assert_eq!(net.load_trcs(&trc_dir("trcs_invalid")), Err(Error::TrcInvalid));
        assert!(!net.has_trcs());
    }

    #[test]
    fn verify_chain_with_trcs() {
        let net = network();
        net.load_trcs(&trc_dir("trcs")).unwrap();
        let chain = chain();
        assert_eq!(net.verify_chain(&chain, VALID_TIME), Ok(()));
        assert_eq!(net.verify_chain(&chain, EXPIRED_TIME), Err(Error::CertChainUnverified));
    }

    #[test]
    fn verify_chain_without_trcs() {
        assert_eq!(network().verify_chain(&chain(), VALID_TIME), Err(Error::CertChainUnverified));
    }

    // A network that has the TRC that a signer refers to does not ask the control service for it
    #[test]
    fn update_trcs_up_to_date() {
        let net = network();
        net.load_trcs(&trc_dir("trcs")).unwrap();
        assert_eq!(net.update_trcs(1, 1, 1, VALID_TIME), Ok(()));
        assert_eq!(net.num_trcs(), 2);
    }

    #[test]
    fn update_trcs_trust_reset() {
        let net = network();
        net.load_trcs(&trc_dir("trcs")).unwrap();
        assert_eq!(net.update_trcs(1, 2, 2, VALID_TIME), Err(Error::TrcInvalid));
        assert_eq!(net.update_trcs(3, 1, 2, VALID_TIME), Err(Error::TrcInvalid));
        assert_eq!(net.num_trcs(), 2);
    }

    #[test]
    fn update_trcs_without_trcs() {
        assert_eq!(network().update_trcs(1, 1, 2, VALID_TIME), Err(Error::TrcInvalid));
    }

    const NUM_THREADS: usize = 8;
    const NUM_ROUNDS: usize = 20;

    // What each client thread of the e2e test server_with_multiple_clients does: load the TRCs into its own network,
    // verify a certificate chain against them and a signature with the chain.
    fn load_and_verify(as_cert: &[u8], ca_cert: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
        let net = network();
        net.load_trcs(&trc_dir("trcs"))?;
        let chain = CertChain::parse(as_cert, ca_cert)?;
        net.verify_chain(&chain, VALID_TIME)?;
        chain.verify_signature(SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256, &[message], signature)
    }

    // Several threads load TRCs and verify at the same time. csnet needs this test for the global state of mbedTLS
    // (PSA), which it resets before each round; the RustCrypto crates have no global state to reset.
    #[test]
    fn load_and_verify_concurrently() {
        let as_cert = fixture("ISD1-ASff00_0_133.as.crt");
        let ca_cert = fixture("ISD1-ASff00_0_133.ca.crt");
        let message = fixture("message");
        let signature = fixture("message.sig");

        let mut num_failed = 0;
        for _ in 0..NUM_ROUNDS {
            // The threads of a round start at the same time
            let start = std::sync::Barrier::new(NUM_THREADS);
            num_failed += std::thread::scope(|scope| {
                let threads: Vec<_> = (0..NUM_THREADS)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            load_and_verify(&as_cert, &ca_cert, &message, &signature)
                        })
                    })
                    .collect();
                threads.into_iter().map(|thread| thread.join().unwrap()).filter(Result::is_err).count()
            });
        }

        assert_eq!(num_failed, 0);
    }
}

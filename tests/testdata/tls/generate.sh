#!/bin/bash
#
# Generates the certificates of the TLS tests: the QUIC tests (tests/unit/quic) and the https mock server of the
# endhost API tests (src/control_plane/endhost_api).
#
# Files (all keys EC P-256, signatures ECDSA with SHA-256, valid for 100 years):
#   ca.pem          self-signed test CA "csnet test CA"; the client trusts it in the verification tests
#   other_ca.pem    second, unrelated self-signed CA "other test CA" that signed nothing; a client that trusts only
#                   this one rejects the server
#   server.pem      server certificate CN=localhost, SAN DNS:quic.test, DNS:localhost and IP:127.0.0.1, signed by
#                   ca.pem; the QUIC test server and the mock server present it
#   wrong_name.pem  server certificate CN=endhost.test, SAN DNS:endhost.test and IP:192.0.2.1, signed by ca.pem, with
#                   the key of server.pem; a client of localhost or 127.0.0.1 rejects its name
#   server.key      private key of server.pem and wrong_name.pem
#
# rsnet adds the files of RSA (keys RSA 2048, signatures RSA PKCS #1 v1.5 with SHA-256, valid for 100 years), which
# "./generate.sh [output directory] rsa" generates alone, with the server.key of the directory:
#   rsa_ca.pem          self-signed test CA "rsnet test RSA CA"
#   rsa_server.pem      server certificate CN=localhost, SAN DNS:localhost and IP:127.0.0.1, signed by rsa_ca.pem
#   rsa_server.key      private key of rsa_server.pem
#   ecdsa_rsa_ca.pem    server certificate CN=localhost, SAN DNS:localhost and IP:127.0.0.1, with the EC key of
#                       server.key, signed by rsa_ca.pem
#
# and a self-signed server certificate, which "./generate.sh [output directory] self-signed" generates alone, with the
# server.key of the directory:
#   self_signed_ca.pem  certificate CN=quic.test, SAN DNS:quic.test, a CA (basic constraints CA:TRUE) with the key of
#                       server.key, which the server presents as it is and the client trusts as its CA
#
# The QUIC tests compare against the name in QUIC_TEST_SERVER_NAME (quic/quic_test_server.h), so keep quic.test in
# sync. The private keys of the CAs are not needed by the tests and are discarded. The certificates are test data only.
#
# Usage: ./generate.sh [output directory] [rsa|self-signed]   (default: the directory of this script)
# Requires OpenSSL >= 1.1.1. Run the unit tests afterwards (cargo test, and ctest -L unit in a build with
# -DBUILD_QUIC=ON for the QUIC tests).

set -euo pipefail

OUT_DIR="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
DAYS=36500

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

mkdir -p "$OUT_DIR"

# Self-signed CA certificate: generate_ca <common name> <certificate file> <key file> [key algorithm options]
generate_ca() {
	local key_opts=("${@:4}")
	[ ${#key_opts[@]} -eq 0 ] && key_opts=(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1)
	openssl req -x509 "${key_opts[@]}" -nodes -sha256 -days "$DAYS" \
		-subj "/CN=$1" \
		-addext "basicConstraints=critical,CA:TRUE" \
		-addext "keyUsage=critical,keyCertSign" \
		-keyout "$3" -out "$2" 2>/dev/null
}

# Server certificate signed by a test CA: generate_server <common name> <SAN> <certificate file> [key] [CA name]
generate_server() {
	local key="${4:-$OUT_DIR/server.key}" ca="${5:-ca}"
	openssl req -new -key "$key" -subj "/CN=$1" -out "$TMP_DIR/server.csr"
	cat > "$TMP_DIR/server.ext" <<EXT
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$2
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EXT
	openssl x509 -req -in "$TMP_DIR/server.csr" -CA "$OUT_DIR/$ca.pem" -CAkey "$TMP_DIR/$ca.key" \
		-set_serial "0x$(openssl rand -hex 16)" -sha256 -days "$DAYS" -extfile "$TMP_DIR/server.ext" \
		-out "$3" 2>/dev/null
}

if [ "${2:-}" = self-signed ]; then
	openssl req -x509 -key "$OUT_DIR/server.key" -sha256 -days "$DAYS" -subj "/CN=quic.test" \
		-addext "basicConstraints=critical,CA:TRUE" -addext "subjectAltName=DNS:quic.test" \
		-out "$OUT_DIR/self_signed_ca.pem" 2>/dev/null
	echo "Generated self_signed_ca.pem in $OUT_DIR"
	exit 0
fi

if [ "${2:-}" != rsa ]; then
generate_ca "csnet test CA" "$OUT_DIR/ca.pem" "$TMP_DIR/ca.key"
generate_ca "other test CA" "$OUT_DIR/other_ca.pem" "$TMP_DIR/other_ca.key"

# Server key (PKCS#8 PEM, readable by OpenSSL and mbedTLS)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OUT_DIR/server.key"
generate_server localhost "DNS:quic.test,DNS:localhost,IP:127.0.0.1" "$OUT_DIR/server.pem"
generate_server endhost.test "DNS:endhost.test,IP:192.0.2.1" "$OUT_DIR/wrong_name.pem"

echo "Generated ca.pem, other_ca.pem, server.pem, wrong_name.pem and server.key in $OUT_DIR"
fi

# The files of RSA
generate_ca "rsnet test RSA CA" "$OUT_DIR/rsa_ca.pem" "$TMP_DIR/rsa_ca.key" -newkey rsa:2048
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$OUT_DIR/rsa_server.key" 2>/dev/null
generate_server localhost "DNS:localhost,IP:127.0.0.1" "$OUT_DIR/rsa_server.pem" "$OUT_DIR/rsa_server.key" rsa_ca
generate_server localhost "DNS:localhost,IP:127.0.0.1" "$OUT_DIR/ecdsa_rsa_ca.pem" "$OUT_DIR/server.key" rsa_ca
echo "Generated rsa_ca.pem, rsa_server.pem, rsa_server.key and ecdsa_rsa_ca.pem in $OUT_DIR"

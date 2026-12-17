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

// ECDSA signatures with the mbedTLS (PSA) of ESP-IDF, for the certificates of the control plane and of TLS
// (src/util/idf_crypto.rs). The key is imported for the call and destroyed after it.

#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

// Verifies the ECDSA signature (r and s, each of the size of the curve) of a hash (SHA-256, SHA-384 or SHA-512 by its
// length) with an uncompressed public key of the NIST curve of `bits` bits: 0 if it is valid, -1 if mbedTLS fails or
// does not support the arguments, -2 if the signature is not valid.
int scion_crypto_ecdsa_verify(size_t bits, const uint8_t *key, size_t key_len, const uint8_t *hash, size_t hash_len,
	const uint8_t *signature, size_t signature_len)
{
	psa_algorithm_t hash_alg = PSA_ALG_NONE;
	switch (hash_len) {
	case 32:
		hash_alg = PSA_ALG_SHA_256;
		break;
	case 48:
		hash_alg = PSA_ALG_SHA_384;
		break;
	case 64:
		hash_alg = PSA_ALG_SHA_512;
		break;
	default:
		return -1;
	}
	if (psa_crypto_init() != PSA_SUCCESS) {
		return -1;
	}
	const psa_algorithm_t alg = PSA_ALG_ECDSA(hash_alg);
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&attributes, alg);
	psa_key_id_t id = PSA_KEY_ID_NULL;
	if (psa_import_key(&attributes, key, key_len, &id) != PSA_SUCCESS) {
		return -1;
	}
	const psa_status_t status = psa_verify_hash(id, alg, hash, hash_len, signature, signature_len);
	psa_destroy_key(id);
	if (status == PSA_ERROR_INVALID_SIGNATURE) {
		return -2;
	}
	return status == PSA_SUCCESS ? 0 : -1;
}

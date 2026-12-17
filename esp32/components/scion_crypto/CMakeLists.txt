# ECDSA signatures for rsnet on the ESP32: the mbedTLS (PSA) of ESP-IDF, called by the Rust library through the
# function of scion_crypto.c (declared in src/util/idf_crypto.rs). The Wi-Fi of ESP-IDF links that code anyway, the
# curves of the RustCrypto crates would add about 330 KB. The component scion links it after the library.
idf_component_register(SRCS "scion_crypto.c"
        REQUIRES mbedtls)

# The application is the Rust crate in this directory (Cargo.toml, src/): a static library with app_main(), which
# components/scion builds with scion_rust_library(). idf.c has the calls of ESP-IDF that are configured with C macros;
# the Rust library calls them, so the component is linked as a whole archive.
idf_component_register(SRCS "idf.c"
        WHOLE_ARCHIVE)

spiffs_create_partition_image(storage ../spiffs_partition FLASH_IN_PROJECT)

if (NOT CMAKE_BUILD_EARLY_EXPANSION)
    if (CONFIG_CSNET_QUIC)
        list(APPEND APP_CARGO_FEATURES quic)
    endif ()
    if (CONFIG_CSNET_QUIC_DEBUG)
        list(APPEND APP_CARGO_FEATURES quic-debug)
    endif ()
    if (CONFIG_CSNET_ENDHOST_API)
        list(APPEND APP_CARGO_FEATURES endhost-api)
    endif ()

    # The Xtensa backend of the Rust toolchain of Espressif also fails on rustls in the link-time optimisation of this
    # crate ("Cannot select: XtensaISD::PCREL_WRAPPER", with fat and thin LTO, at any opt-level and number of codegen
    # units of rustls; the one of rsnet alone works), so it is built without LTO across crates there
    if (CONFIG_IDF_TARGET_ARCH_XTENSA AND CONFIG_CSNET_QUIC)
        set(APP_CARGO_ARGS --config profile.release.lto=false)
    endif ()

    # The QUIC client is the one of the example simple_quic_client, which the crate includes
    scion_rust_library(embedded_scion_rs CRATE ${CMAKE_CURRENT_LIST_DIR} LIB embedded_scion
            FEATURES ${APP_CARGO_FEATURES}
            SOURCES ${CMAKE_CURRENT_LIST_DIR}/../../examples/simple_quic_client/client.rs
            ${CMAKE_CURRENT_LIST_DIR}/Cargo.lock
            REQUIRES nvs_flash esp_netif esp_event spiffs esp_system protocol_examples_common espressif__led_strip
            CARGO_ARGS ${APP_CARGO_ARGS})
    target_link_libraries(${COMPONENT_LIB} INTERFACE embedded_scion_rs)
endif ()

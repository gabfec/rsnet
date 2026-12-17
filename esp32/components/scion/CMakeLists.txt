# The component scion: the rsnet library is Rust code that cargo builds into a static library, which the component links. The ESP-IDF
# provides the C library (newlib), the sockets (lwIP) and the threads (FreeRTOS) that the Rust standard library uses.
# The cargo build is scion_rust_library() of project_include.cmake.
set(SCION_ROOT ${CMAKE_CURRENT_LIST_DIR}/../../..)

# The library has no C sources, the component provides the public headers and links the Rust library
idf_component_register(INCLUDE_DIRS "${SCION_ROOT}/include"
        REQUIRES esp_libc lwip pthread vfs esp_hw_support scion_crypto)

# The early expansion of the build system, which only collects the requirements, cannot run the commands below
if (NOT CMAKE_BUILD_EARLY_EXPANSION)
# The firmware can contain the Rust standard library only once. A project whose application is a Rust crate that
# depends on rsnet builds that crate with scion_rust_library() and sets the build property SCION_RUST_APP (see
# esp32/CMakeLists.txt): the static library of the crate contains rsnet, and the component only provides the headers.
idf_build_get_property(SCION_RUST_APP SCION_RUST_APP)
if (NOT SCION_RUST_APP)
    # The QUIC library scion_quic is the feature quic of the Rust library (one static library can hold the Rust
    # standard library only once), see components/scion_quic
    if (CONFIG_CSNET_QUIC)
        set(SCION_CARGO_FEATURES quic)
    endif ()

    scion_rust_library(scion_rs CRATE ${SCION_ROOT} LIB scion FEATURES ${SCION_CARGO_FEATURES})
    target_link_libraries(${COMPONENT_LIB} INTERFACE scion_rs)
endif ()
endif ()

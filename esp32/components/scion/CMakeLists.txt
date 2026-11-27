# The component scion: the rsnet library is Rust code that cargo builds into a static library, which the component links. The ESP-IDF
# provides the C library (newlib), the sockets (lwIP) and the threads (FreeRTOS) that the Rust standard library uses.
set(SCION_ROOT ${CMAKE_CURRENT_LIST_DIR}/../../..)

# The Rust target of the chip. The chips with an Xtensa core (ESP32, ESP32-S2 and ESP32-S3) need the Rust toolchain of
# Espressif (installed with espup), which is selected with `cargo +esp`. The RISC-V chips use the standard toolchain.
if (IDF_TARGET STREQUAL "esp32c2" OR IDF_TARGET STREQUAL "esp32c3")
    set(SCION_RUST_TARGET riscv32imc-esp-espidf)
    set(SCION_CARGO_TOOLCHAIN "")
elseif (IDF_TARGET STREQUAL "esp32c5" OR IDF_TARGET STREQUAL "esp32c6" OR IDF_TARGET STREQUAL "esp32h2"
        OR IDF_TARGET STREQUAL "esp32p4")
    set(SCION_RUST_TARGET riscv32imac-esp-espidf)
    set(SCION_CARGO_TOOLCHAIN "")
elseif (IDF_TARGET STREQUAL "esp32")
    set(SCION_RUST_TARGET xtensa-esp32-espidf)
    set(SCION_CARGO_TOOLCHAIN +esp)
elseif (IDF_TARGET STREQUAL "esp32s2")
    set(SCION_RUST_TARGET xtensa-esp32s2-espidf)
    set(SCION_CARGO_TOOLCHAIN +esp)
elseif (IDF_TARGET STREQUAL "esp32s3")
    set(SCION_RUST_TARGET xtensa-esp32s3-espidf)
    set(SCION_CARGO_TOOLCHAIN +esp)
else ()
    message(FATAL_ERROR "No Rust target is known for the chip ${IDF_TARGET}")
endif ()

# The library has no C sources, the component provides the public headers and links the Rust library
idf_component_register(INCLUDE_DIRS "${SCION_ROOT}/include"
        REQUIRES esp_libc lwip pthread vfs esp_hw_support)

# The QUIC library scion_quic is the feature quic of the Rust library (one static library can hold the Rust standard
# library only once), see components/scion_quic
if (CONFIG_CSNET_QUIC)
    set(SCION_CARGO_FEATURES --features quic)
endif ()


# The Xtensa backend of the Rust toolchain of Espressif fails on rustls compiled as one codegen unit ("Cannot select:
# XtensaISD::PCREL_WRAPPER", also with opt-level s or 1), so rustls is compiled in several there
if (SCION_CARGO_TOOLCHAIN STREQUAL "+esp")
    set(SCION_CARGO_CONFIG --config "profile.release.package.rustls.codegen-units=16")
endif ()

# The early expansion of the build system, which only collects the requirements, cannot run the commands below
if (NOT CMAKE_BUILD_EARLY_EXPANSION)
find_program(SCION_CARGO cargo REQUIRED)

set(SCION_CARGO_DIR ${CMAKE_CURRENT_BINARY_DIR}/cargo)
set(SCION_RUST_LIB ${SCION_CARGO_DIR}/${SCION_RUST_TARGET}/release/libscion.a)
file(GLOB_RECURSE SCION_RUST_SOURCES CONFIGURE_DEPENDS ${SCION_ROOT}/src/*.rs)

# The standard library is built from source for the chip (-Zbuild-std), which cargo only allows on nightly toolchains.
# RUSTC_BOOTSTRAP lets the stable one do it as well. The library has no bootstrapper on this platform.
add_custom_command(
        OUTPUT ${SCION_RUST_LIB}
        COMMAND ${CMAKE_COMMAND} -E env RUSTC_BOOTSTRAP=1 CARGO_TARGET_DIR=${SCION_CARGO_DIR}
        ${SCION_CARGO} ${SCION_CARGO_TOOLCHAIN} build --lib --release --target ${SCION_RUST_TARGET} ${SCION_CARGO_FEATURES} ${SCION_CARGO_CONFIG}
        -Zbuild-std=std,panic_abort --manifest-path ${SCION_ROOT}/Cargo.toml
        DEPENDS ${SCION_RUST_SOURCES} ${SCION_ROOT}/Cargo.toml ${SDKCONFIG_HEADER}
        COMMENT "Building the Rust library libscion.a for ${SCION_RUST_TARGET} with cargo"
        VERBATIM
)
add_custom_target(scion_rust DEPENDS ${SCION_RUST_LIB})

# REQUIRES makes the linker look for the C library, lwIP and the threads after the Rust library, which uses them
add_prebuilt_library(scion_rs ${SCION_RUST_LIB} REQUIRES esp_libc lwip pthread vfs esp_hw_support)
add_dependencies(scion_rs scion_rust)
target_link_libraries(${COMPONENT_LIB} INTERFACE scion_rs)
endif ()

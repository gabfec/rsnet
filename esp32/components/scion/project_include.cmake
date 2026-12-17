# scion_rust_library(<target> CRATE <dir> LIB <name> [FEATURES <feature>...] [SOURCES <file>...]
#                    [REQUIRES <component>...] [CARGO_ARGS <arg>...])
#
# Builds the static library lib<name>.a of the Rust crate in <dir> with cargo for the chip, and imports it as the
# library <target>. The component scion uses it for the rsnet library itself, a project whose application is a Rust
# crate that depends on rsnet (like esp32/main) uses it for that crate, see components/scion/CMakeLists.txt.
#
# FEATURES are the cargo features of the crate, SOURCES further files outside of <dir>/src and the sources of rsnet
# that the crate is built from, REQUIRES the components whose functions the crate calls (the C library, lwIP, the
# threads and the VFS are always linked after it), CARGO_ARGS further arguments of `cargo build`. Call it from a
# component's CMakeLists.txt, outside of the early expansion (CMAKE_BUILD_EARLY_EXPANSION).
function(scion_rust_library target)
    cmake_parse_arguments(arg "" "CRATE;LIB" "FEATURES;SOURCES;REQUIRES;CARGO_ARGS" ${ARGN})
    get_filename_component(scion_root ${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../../.. ABSOLUTE)

    # The Rust target of the chip. The chips with an Xtensa core (ESP32, ESP32-S2 and ESP32-S3) need the Rust toolchain
    # of Espressif (installed with espup), which is selected with `cargo +esp`. The RISC-V chips use the standard
    # toolchain.
    if (IDF_TARGET STREQUAL "esp32c2" OR IDF_TARGET STREQUAL "esp32c3")
        set(rust_target riscv32imc-esp-espidf)
        set(toolchain "")
    elseif (IDF_TARGET STREQUAL "esp32c5" OR IDF_TARGET STREQUAL "esp32c6" OR IDF_TARGET STREQUAL "esp32h2"
            OR IDF_TARGET STREQUAL "esp32p4")
        set(rust_target riscv32imac-esp-espidf)
        set(toolchain "")
    elseif (IDF_TARGET STREQUAL "esp32")
        set(rust_target xtensa-esp32-espidf)
        set(toolchain +esp)
    elseif (IDF_TARGET STREQUAL "esp32s2")
        set(rust_target xtensa-esp32s2-espidf)
        set(toolchain +esp)
    elseif (IDF_TARGET STREQUAL "esp32s3")
        set(rust_target xtensa-esp32s3-espidf)
        set(toolchain +esp)
    else ()
        message(FATAL_ERROR "No Rust target is known for the chip ${IDF_TARGET}")
    endif ()

    if (arg_FEATURES)
        list(JOIN arg_FEATURES "," features)
        set(cargo_features --features ${features})
    endif ()

    # The Xtensa backend of the Rust toolchain of Espressif fails on rustls compiled as one codegen unit ("Cannot select:
    # XtensaISD::PCREL_WRAPPER", also with opt-level s or 1), so rustls is compiled in several there
    if (toolchain STREQUAL "+esp")
        set(cargo_config --config "profile.release.package.rustls.codegen-units=16")
    endif ()

    find_program(SCION_CARGO cargo REQUIRED)

    set(cargo_dir ${CMAKE_CURRENT_BINARY_DIR}/cargo)
    set(lib ${cargo_dir}/${rust_target}/release/lib${arg_LIB}.a)
    file(GLOB_RECURSE sources CONFIGURE_DEPENDS ${scion_root}/src/*.rs ${arg_CRATE}/src/*.rs)

    # The standard library is built from source for the chip (-Zbuild-std), which cargo only allows on nightly
    # toolchains. RUSTC_BOOTSTRAP lets the stable one do it as well. The library has no bootstrapper on this platform.
    add_custom_command(
            OUTPUT ${lib}
            COMMAND ${CMAKE_COMMAND} -E env RUSTC_BOOTSTRAP=1 CARGO_TARGET_DIR=${cargo_dir}
            ${SCION_CARGO} ${toolchain} build --lib --release --target ${rust_target} ${cargo_features} ${cargo_config}
            ${arg_CARGO_ARGS}
            -Zbuild-std=std,panic_abort --manifest-path ${arg_CRATE}/Cargo.toml
            DEPENDS ${sources} ${arg_SOURCES} ${scion_root}/Cargo.toml ${arg_CRATE}/Cargo.toml ${SDKCONFIG_HEADER}
            COMMENT "Building the Rust library lib${arg_LIB}.a for ${rust_target} with cargo"
            VERBATIM
    )
    add_custom_target(${target}_cargo DEPENDS ${lib})

    # REQUIRES makes the linker look for the C library, lwIP, the threads, the ECDSA of mbedTLS (scion_crypto) and the
    # other components after the Rust library, which uses them
    add_prebuilt_library(${target} ${lib} REQUIRES esp_libc lwip pthread vfs esp_hw_support scion_crypto
            ${arg_REQUIRES})
    add_dependencies(${target} ${target}_cargo)
endfunction()

# The unit tests of the library are Rust tests (cargo test). The QUIC library (-DBUILD_QUIC=ON) is also tested with the
# QUIC tests of csnet, in C: they run the Rust client against the test server of csnet, which uses ngtcp2 and picotls
# with mbedTLS. These are only built for the tests, the library does not use them.

if (NOT BUILD_QUIC)
    return()
endif ()

set(QUIC_TEST_DEPS_DIR ${CMAKE_CURRENT_BINARY_DIR}/dependencies)

# Fetch cmocka (https://cmocka.org/), a unit testing framework for C.
ExternalProject_Add(
        cmocka
        GIT_REPOSITORY https://gitlab.com/cmocka/cmocka.git
        GIT_TAG cmocka-2.0.2
        GIT_SHALLOW TRUE
        UPDATE_DISCONNECTED TRUE
        CMAKE_ARGS -DCMAKE_INSTALL_PREFIX=${QUIC_TEST_DEPS_DIR} -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DWITH_EXAMPLES=OFF ${DEPENDENCY_LAUNCHER_ARGS}
        BUILD_BYPRODUCTS ${QUIC_TEST_DEPS_DIR}/lib/libcmocka.a
)

# mbedTLS 4.1, as csnet uses it
ExternalProject_Add(
        mbedtls
        URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-4.1.0/mbedtls-4.1.0.tar.bz2
        URL_HASH SHA256=377a09cf8eb81b5fb2707045e5522d5489d3309fed5006c9874e60558fc81d10
        DOWNLOAD_NO_PROGRESS TRUE
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        CMAKE_ARGS -DCMAKE_INSTALL_PREFIX=${QUIC_TEST_DEPS_DIR} -DCMAKE_BUILD_TYPE=Release -DENABLE_PROGRAMS=OFF
        -DENABLE_TESTING=OFF -DMBEDTLS_FATAL_WARNINGS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON
        ${DEPENDENCY_LAUNCHER_ARGS}
        BUILD_BYPRODUCTS ${QUIC_TEST_DEPS_DIR}/lib/libmbedtls.a ${QUIC_TEST_DEPS_DIR}/lib/libmbedx509.a
        ${QUIC_TEST_DEPS_DIR}/lib/libtfpsacrypto.a
)

# ngtcp2 is compiled from its sources (see cmake/Ngtcp2Sources.cmake)
include(FetchContent)
FetchContent_Declare(ngtcp2_src
        GIT_REPOSITORY https://github.com/ngtcp2/ngtcp2.git
        GIT_TAG v1.12.0
        GIT_SHALLOW TRUE
        SOURCE_SUBDIR no-cmake)
FetchContent_MakeAvailable(ngtcp2_src)
list(APPEND CMAKE_MODULE_PATH ${PROJECT_SOURCE_DIR}/cmake)
include(Ngtcp2Sources)
scion_ngtcp2_sources(${ngtcp2_src_SOURCE_DIR} picotls ${CMAKE_CURRENT_BINARY_DIR}/ngtcp2_gen)

FetchContent_Declare(picotls_src
        GIT_REPOSITORY https://github.com/h2o/picotls.git
        GIT_TAG 0729692aa977ad8bfcca21884915cb3d22a1d285 # no releases, pinned commit (2026-11-04)
        # picotls passes SIZE_MAX as AEAD output size, which fails with mbedTLS >= 3.6
        PATCH_COMMAND sh -c "git apply --reverse --check ${CMAKE_CURRENT_SOURCE_DIR}/quic/patches/picotls-mbedtls-aead-output-size.patch 2>/dev/null || git apply ${CMAKE_CURRENT_SOURCE_DIR}/quic/patches/picotls-mbedtls-aead-output-size.patch"
        SOURCE_SUBDIR no-cmake)
FetchContent_MakeAvailable(picotls_src)
set(PICOTLS_SOURCES ${picotls_src_SOURCE_DIR}/lib/picotls.c ${picotls_src_SOURCE_DIR}/lib/hpke.c
        ${picotls_src_SOURCE_DIR}/lib/mbedtls.c ${picotls_src_SOURCE_DIR}/lib/pembase64.c)

add_executable(quic_unit_tests
        quic/quic_main.c
        quic/test_quic.c
        quic/quic_test_server.c
        quic/quic_test_tls_picotls.c
        data_plane/socket_fixture.c
        ${NGTCP2_SOURCES}
        ${PICOTLS_SOURCES}
)
add_dependencies(quic_unit_tests cmocka mbedtls)
set_source_files_properties(${NGTCP2_SOURCES} ${PICOTLS_SOURCES} PROPERTIES COMPILE_OPTIONS -w)
# The ChaCha20 API of mbedTLS 4 is private, picotls/lib/mbedtls.c needs it for QUIC header protection
set_source_files_properties(${picotls_src_SOURCE_DIR}/lib/mbedtls.c PROPERTIES
        COMPILE_DEFINITIONS MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS)
target_compile_definitions(quic_unit_tests PRIVATE ${NGTCP2_DEFINITIONS}
        QUIC_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../testdata/tls"
        TEST_FIXTURE_TOPOLOGY="${CMAKE_CURRENT_SOURCE_DIR}/quic/topology.json")
# The shims are searched first, see lib/quic/CMakeLists.txt of csnet
target_include_directories(quic_unit_tests BEFORE PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/quic/compat
        ${CMAKE_CURRENT_SOURCE_DIR}/quic/compat/mbedtls4)
target_include_directories(quic_unit_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${NGTCP2_INCLUDE_DIRS}
        ${picotls_src_SOURCE_DIR}/include ${QUIC_TEST_DEPS_DIR}/include)
target_link_libraries(quic_unit_tests PRIVATE scion_quic ${QUIC_TEST_DEPS_DIR}/lib/libcmocka.a
        ${QUIC_TEST_DEPS_DIR}/lib/libmbedtls.a ${QUIC_TEST_DEPS_DIR}/lib/libmbedx509.a
        ${QUIC_TEST_DEPS_DIR}/lib/libtfpsacrypto.a pthread)

add_test(NAME quic_unit_tests COMMAND quic_unit_tests)
set_tests_properties(quic_unit_tests PROPERTIES LABELS "unit")

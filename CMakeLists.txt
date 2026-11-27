cmake_minimum_required(VERSION 3.22)
project(rsnet C)

include(CTest)

option(BUILD_LIB "build the Rust library" ON)
option(BUILD_CMD "build command line tools" ON)
option(BUILD_TESTS "build tests (the Rust unit tests and the C end-to-end tests)" OFF)
option(BUILD_EXAMPLES "build the C examples" OFF)
option(BUILD_QUIC "build the QUIC library scion_quic (the cargo feature quic of the library)" OFF)
option(BUILD_BENCHMARKS "build the benchmarks (needs a C++ compiler)" OFF)

# Copy topology file
if (EXISTS "${CMAKE_SOURCE_DIR}/topology/topology.json")
    configure_file(topology/topology.json ${CMAKE_CURRENT_BINARY_DIR}/topology/topology.json COPYONLY)
else ()
    configure_file(topology/topology.default.json ${CMAKE_CURRENT_BINARY_DIR}/topology/topology.json COPYONLY)
endif ()

set(CMAKE_C_STANDARD 11)
set(ALLOW_DUPLICATE_CUSTOM_TARGETS TRUE)
set(BUILD_TESTING ${BUILD_TESTS})

# The dependencies of the examples that use make would otherwise be built with one job.
cmake_host_system_information(RESULT JOBS QUERY NUMBER_OF_LOGICAL_CORES)

# ExternalProject does not pass the compiler launchers (for example ccache) on to the dependencies.
include(ExternalProject)
set(DEPENDENCY_LAUNCHER_ARGS -DCMAKE_C_COMPILER_LAUNCHER=${CMAKE_C_COMPILER_LAUNCHER}
        -DCMAKE_CXX_COMPILER_LAUNCHER=${CMAKE_CXX_COMPILER_LAUNCHER})

# The same goes for the dependencies that use configure scripts and make, which take the compiler from CC.
if (CMAKE_C_COMPILER_LAUNCHER)
    string(JOIN " " DEPENDENCY_CC ${CMAKE_C_COMPILER_LAUNCHER} ${CMAKE_C_COMPILER})
    set(DEPENDENCY_ENV ${CMAKE_COMMAND} -E env "CC=${DEPENDENCY_CC}")
endif ()

# ---------------------------------------------------------------------------------------------------------------------
# The library: built by cargo, imported as the CMake target `scion`, exactly like csnet's `scion` target.
# ---------------------------------------------------------------------------------------------------------------------
if (BUILD_LIB OR BUILD_CMD OR BUILD_TESTS OR BUILD_EXAMPLES OR BUILD_BENCHMARKS)
    find_program(CARGO cargo REQUIRED)
    find_package(Threads REQUIRED)

    set(CARGO_TARGET_DIR ${CMAKE_CURRENT_BINARY_DIR}/cargo)
    if (CMAKE_BUILD_TYPE STREQUAL "Debug")
        set(CARGO_PROFILE_ARGS "")
        set(CARGO_PROFILE_DIR debug)
    else ()
        set(CARGO_PROFILE_ARGS --release)
        set(CARGO_PROFILE_DIR release)
    endif ()
    set(SCION_LIB_FILE ${CARGO_TARGET_DIR}/${CARGO_PROFILE_DIR}/libscion.a)
    # scion_quic is part of the Rust library when it is built with the feature quic: one static library can hold the
    # Rust standard library only once
    if (BUILD_QUIC)
        set(CARGO_FEATURE_ARGS --features quic)
    endif ()

    file(GLOB_RECURSE SCION_RUST_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/*.rs)
    add_custom_command(
            OUTPUT ${SCION_LIB_FILE}
            COMMAND ${CMAKE_COMMAND} -E env CARGO_TARGET_DIR=${CARGO_TARGET_DIR}
            ${CARGO} build --lib ${CARGO_PROFILE_ARGS} ${CARGO_FEATURE_ARGS} --manifest-path ${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml
            DEPENDS ${SCION_RUST_SOURCES} ${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
            COMMENT "Building the Rust library libscion.a with cargo"
            VERBATIM
    )
    add_custom_target(scion_rust ALL DEPENDS ${SCION_LIB_FILE})

    add_library(scion STATIC IMPORTED GLOBAL)
    set_target_properties(scion PROPERTIES IMPORTED_LOCATION ${SCION_LIB_FILE})
    add_dependencies(scion scion_rust)
    # public headers
    target_include_directories(scion INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    # the standard library of Rust needs these
    target_link_libraries(scion INTERFACE Threads::Threads ${CMAKE_DL_LIBS} m resolv)
    if (APPLE)
        target_link_libraries(scion INTERFACE "-framework CoreFoundation" "-framework Security")
        target_link_options(scion INTERFACE -Wl,-dead_strip)
    else ()
        # libscion.a is one large Rust object with a section per function: drop what a program does not use
        target_link_options(scion INTERFACE -Wl,--gc-sections)
        # Size note: libscion.a bundles the debug info of the Rust standard library, which makes the programs about
        # 4 MB larger. Strip it with -Wl,--strip-all (or the strip tool) for programs that are not debug builds.
    endif ()

    if (BUILD_QUIC)
        add_library(scion_quic INTERFACE)
        target_link_libraries(scion_quic INTERFACE scion)
    endif ()

    # install library with public headers
    install(FILES ${SCION_LIB_FILE} DESTINATION lib)
    install(DIRECTORY include/scion DESTINATION include)
endif ()

if (BUILD_CMD OR BUILD_TESTING)
    add_subdirectory(cmd)
endif ()

if (BUILD_EXAMPLES)
    add_subdirectory(examples)
endif ()

if (BUILD_TESTING)
    # The unit tests are Rust unit tests: they are part of the library crate.
    add_test(NAME unit_tests
            COMMAND ${CMAKE_COMMAND} -E env CARGO_TARGET_DIR=${CARGO_TARGET_DIR}
            ${CARGO} test --lib ${CARGO_FEATURE_ARGS} --manifest-path ${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(unit_tests PROPERTIES LABELS "unit")

    add_subdirectory(tests/unit)
    add_subdirectory(tests/e2e)
endif ()

if (BUILD_BENCHMARKS)
    add_subdirectory(benchmarks)
endif ()

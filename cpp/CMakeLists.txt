cmake_minimum_required(VERSION 3.25)
project(sentinel LANGUAGES CXX VERSION 0.0.1)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(SENTINEL_WERROR "Treat compiler warnings as errors" OFF)
option(SENTINEL_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(SENTINEL_BUILD_TESTS "Build unit tests" ON)
option(SENTINEL_FUZZ "Build libFuzzer targets (Clang only)" OFF)

add_library(sentinel_warnings INTERFACE)
target_compile_options(sentinel_warnings INTERFACE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
    -Wold-style-cast -Wnon-virtual-dtor -Wnull-dereference -Wdouble-promotion
    $<$<BOOL:${SENTINEL_WERROR}>:-Werror>)

if(SENTINEL_FUZZ)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "SENTINEL_FUZZ requires Clang")
    endif()
    add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all
                        -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
elseif(SENTINEL_SANITIZE)
    # -fno-sanitize-recover makes the first UBSan report fail the test instead of only printing.
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all
                        -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)

add_library(sentinel_core STATIC src/decode.cpp src/flow.cpp)
target_include_directories(sentinel_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_features(sentinel_core PUBLIC cxx_std_20)
target_link_libraries(sentinel_core PRIVATE sentinel_warnings)

add_library(sentinel_capture STATIC src/capture.cpp)
target_link_libraries(sentinel_capture PUBLIC sentinel_core PkgConfig::PCAP PRIVATE sentinel_warnings)

add_executable(sentinel-decode-stats src/tools/decode_stats.cpp)
target_link_libraries(sentinel-decode-stats PRIVATE sentinel_capture sentinel_warnings)

if(SENTINEL_FUZZ)
    add_executable(fuzz_decode fuzz/fuzz_decode.cpp)
    target_link_libraries(fuzz_decode PRIVATE sentinel_core sentinel_warnings)
    target_link_options(fuzz_decode PRIVATE -fsanitize=fuzzer,address,undefined)
endif()

if(SENTINEL_BUILD_TESTS)
    enable_testing()
    find_package(Catch2 3.4 QUIET)
    if(NOT Catch2_FOUND)
        include(FetchContent)
        FetchContent_Declare(Catch2
            GIT_REPOSITORY https://github.com/catchorg/Catch2.git
            GIT_TAG v3.4.0
            GIT_SHALLOW TRUE)
        FetchContent_MakeAvailable(Catch2)
        list(APPEND CMAKE_MODULE_PATH ${catch2_SOURCE_DIR}/extras)
    endif()
    include(Catch)

    add_executable(sentinel_tests tests/test_byte_reader.cpp tests/test_decode.cpp
                                  tests/test_capture.cpp tests/test_flow.cpp)
    target_link_libraries(sentinel_tests PRIVATE sentinel_capture sentinel_warnings
                                                 Catch2::Catch2WithMain)
    catch_discover_tests(sentinel_tests)
endif()

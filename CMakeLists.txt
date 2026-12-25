cmake_minimum_required(VERSION 3.16)

project(field_engine
    VERSION 0.1.0
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(FIELD_ENGINE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(FIELD_ENGINE_WERROR "Treat compiler warnings as errors" ON)
option(FIELD_ENGINE_BUILD_TESTS "Build unit tests when tests/CMakeLists.txt exists" ON)
option(FIELD_ENGINE_BUILD_BENCHMARKS "Build benchmarks when benchmarks/CMakeLists.txt exists" ON)

find_package(Threads REQUIRED)

add_library(field_engine_warnings INTERFACE)
target_compile_options(field_engine_warnings INTERFACE
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wshadow
    $<$<BOOL:${FIELD_ENGINE_WERROR}>:-Werror>
)

add_library(field_engine_sanitizers INTERFACE)
if(FIELD_ENGINE_SANITIZERS)
    target_compile_options(field_engine_sanitizers INTERFACE
        -fsanitize=address,undefined
        -fno-omit-frame-pointer
    )
    target_link_options(field_engine_sanitizers INTERFACE
        -fsanitize=address,undefined
    )
endif()

add_library(field_engine_api INTERFACE)
target_include_directories(field_engine_api INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_features(field_engine_api INTERFACE cxx_std_20)
target_link_libraries(field_engine_api INTERFACE
    Threads::Threads
    field_engine_warnings
    field_engine_sanitizers
)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/CMakeLists.txt")
    add_subdirectory(src)
endif()

if(FIELD_ENGINE_BUILD_TESTS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/CMakeLists.txt")
    enable_testing()
    add_subdirectory(tests)
endif()

if(FIELD_ENGINE_BUILD_BENCHMARKS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/CMakeLists.txt")
    add_subdirectory(benchmarks)
endif()

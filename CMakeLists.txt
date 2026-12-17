# Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT
#
# xxformatviewer: the shared document model, providers, console driver and
# GUI/TUI shell of the CX*Viewer programs (CXPEViewer, ...).
#
# Targets:
#   xxformatviewer::xxformatviewer     document model, providers, console driver
#   xxformatviewer::xxformatviewer_ui  the GUI/TUI shell (needs xxwidgets;
#                                      built when XXFORMATVIEWER_BUILD_UI is ON)
#
# Dependencies come from the parent project when their targets already exist
# (xxfclib::xxfclib, xxdatastructs::xxdatastructs, xxdemangle::xxdemangle,
# cdisasm::cdisasm, xxwidgets::xxwidgets); otherwise they are added from the
# sibling _mylibs checkouts.
cmake_minimum_required(VERSION 3.21)
project(xxformatviewer VERSION 0.1.0 DESCRIPTION "Executable format viewer model" LANGUAGES C)

option(XXFORMATVIEWER_BUILD_UI "Build the GUI/TUI shell (needs xxwidgets)" ON)
option(XXFORMATVIEWER_BUILD_TESTS "Build the library tests" ${PROJECT_IS_TOP_LEVEL})

set(_xxfv_mylibs "${CMAKE_CURRENT_SOURCE_DIR}/..")
if(IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/dep")
    set(_xxfv_mylibs "${CMAKE_CURRENT_SOURCE_DIR}/dep")
endif()
set(XXFORMATVIEWER_XXFCLIB_DIR "${_xxfv_mylibs}/xxfclib" CACHE PATH "xxfclib checkout")
set(XXFORMATVIEWER_XXDATASTRUCTS_DIR "${_xxfv_mylibs}/xxdatastructs" CACHE PATH "xxdatastructs checkout")
set(XXFORMATVIEWER_XXDEMANGLE_DIR "${_xxfv_mylibs}/xxdemangle" CACHE PATH "xxdemangle checkout")
set(XXFORMATVIEWER_CDISASM_DIR "${_xxfv_mylibs}/cdisasm" CACHE PATH "cdisasm checkout")
set(XXFORMATVIEWER_XXWIDGETS_DIR "${_xxfv_mylibs}/xxwidgets" CACHE PATH "xxwidgets checkout")

# ------------------------------------------------------------ dependencies

if(NOT TARGET xxfclib::xxfclib)
    # The disassembly pages decode x86 and ARM; the embedded cdisasm build
    # needs its ARM decoder and extended opcodes switched on.
    set(XXFC_CDISASM_ENABLE_ARM ON)
    set(XXFC_CDISASM_ENABLE_EXTRA ON)
    function(xxformatviewer_add_xxfclib)
        set(BUILD_SHARED_LIBS OFF)
        set(XXFC_BUILD_BOTH OFF)
        set(XXFC_BUILD_DIE_ENGINE OFF)
        set(XXFC_STATIC_NO_CRT OFF)
        set(XXFC_SHARED_NO_CRT OFF)
        set(XXFC_BUILD_TESTS OFF)
        set(XXFC_BUILD_SAMPLES OFF)
        foreach(_stream DATASTRUCTS IMPORT EXPORT RESOURCES METADATA SYMBOLS)
            set(XXFC_ENABLE_STREAM_${_stream} ON)
        endforeach()
        if(NOT DEFINED XXFC_CDISASM_DIR)
            set(XXFC_CDISASM_DIR "${XXFORMATVIEWER_CDISASM_DIR}" CACHE PATH "cdisasm checkout for xxfclib")
        endif()
        add_subdirectory("${XXFORMATVIEWER_XXFCLIB_DIR}" "${CMAKE_BINARY_DIR}/deps/xxfclib" EXCLUDE_FROM_ALL)
    endfunction()
    xxformatviewer_add_xxfclib()
endif()
if(COMMAND xxfclib_require_streams)
    xxfclib_require_streams(xxfclib::xxfclib DATASTRUCTS IMPORT EXPORT RESOURCES SYMBOLS)
endif()
if(NOT TARGET cdisasm::cdisasm)
    function(xxformatviewer_add_cdisasm)
        set(BUILD_TESTING OFF)
        set(BUILD_SHARED_LIBS OFF)
        set(CDISASM_BUILD_SHARED_LIBS OFF)
        set(CDISASM_BUILD_EXAMPLES OFF)
        set(CDISASM_BUILD_FUZZERS OFF)
        add_subdirectory("${XXFORMATVIEWER_CDISASM_DIR}" "${CMAKE_BINARY_DIR}/deps/cdisasm" EXCLUDE_FROM_ALL)
    endfunction()
    xxformatviewer_add_cdisasm()
endif()
if(NOT TARGET xxdatastructs::xxdatastructs)
    function(xxformatviewer_add_xxdatastructs)
        set(XXDATASTRUCTS_BUILD_TESTS OFF)
        set(XXDATASTRUCTS_BUILD_TOOLS OFF)
        add_subdirectory("${XXFORMATVIEWER_XXDATASTRUCTS_DIR}" "${CMAKE_BINARY_DIR}/deps/xxdatastructs" EXCLUDE_FROM_ALL)
    endfunction()
    xxformatviewer_add_xxdatastructs()
endif()
if(NOT TARGET xxdemangle::xxdemangle)
    function(xxformatviewer_add_xxdemangle)
        set(BUILD_SHARED_LIBS OFF)
        set(XXDEMANGLE_BUILD_BOTH OFF)
        set(XXDEMANGLE_BUILD_TESTS OFF)
        set(XXDEMANGLE_BUILD_CLI OFF)
        set(XXDEMANGLE_BUILD_PRIVATE_TESTS OFF)
        add_subdirectory("${XXFORMATVIEWER_XXDEMANGLE_DIR}" "${CMAKE_BINARY_DIR}/deps/xxdemangle" EXCLUDE_FROM_ALL)
    endfunction()
    xxformatviewer_add_xxdemangle()
endif()

function(xxformatviewer_configure target)
    target_compile_features(${target} PRIVATE c_std_11)
    set_target_properties(${target} PROPERTIES C_EXTENSIONS OFF)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /utf-8)
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
        target_compile_definitions(${target} PRIVATE _FILE_OFFSET_BITS=64)
        if(UNIX)
            target_compile_definitions(${target} PRIVATE _POSIX_C_SOURCE=200809L)
        endif()
    endif()
endfunction()

# ------------------------------------------------------------------- core

# Every provider lives in src/providers/<name>/ and is listed once in
# src/providers/providers.inc; its sources are found here.
file(GLOB _xxfv_provider_sources CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/providers/*/*.c")
add_library(xxformatviewer STATIC
    include/xxformatviewer/xxformatviewer.h
    include/xxformatviewer/xxfv_console.h
    src/xxfv_internal.h
    src/xxfv_text.c
    src/xxfv_document.c
    src/xxfv_data.c
    src/xxfv_generic.c
    src/xxfv_console.c
    src/providers/providers.inc
    src/providers/xxfv_registry.c
    ${_xxfv_provider_sources})
add_library(xxformatviewer::xxformatviewer ALIAS xxformatviewer)
target_include_directories(xxformatviewer PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include" PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(xxformatviewer PUBLIC xxfclib::xxfclib xxdatastructs::xxdatastructs xxdemangle::xxdemangle cdisasm::cdisasm)
if(WIN32)
    target_link_libraries(xxformatviewer PUBLIC shell32)
endif()
xxformatviewer_configure(xxformatviewer)

# --------------------------------------------------------------------- ui

if(XXFORMATVIEWER_BUILD_UI)
    if(NOT TARGET xxwidgets::xxwidgets)
        function(xxformatviewer_add_xxwidgets)
            set(BUILD_SHARED_LIBS OFF)
            set(XXWIDGETS_BUILD_EXAMPLES OFF)
            set(XXWIDGETS_BUILD_TESTS OFF)
            set(XXWIDGETS_BUILD_SETTINGS OFF)
            set(XXWIDGETS_BUILD_INSPECTORS OFF)
            set(XXWIDGETS_USE_XXFCLIB_TARGET ON)
            set(XXWIDGETS_XXFCLIB_DIR "${XXFORMATVIEWER_XXFCLIB_DIR}")
            add_subdirectory("${XXFORMATVIEWER_XXWIDGETS_DIR}" "${CMAKE_BINARY_DIR}/deps/xxwidgets" EXCLUDE_FROM_ALL)
        endfunction()
        xxformatviewer_add_xxwidgets()
    endif()
    add_library(xxformatviewer_ui STATIC include/xxformatviewer/xxfv_shell.h src/xxfv_shell.c)
    add_library(xxformatviewer::xxformatviewer_ui ALIAS xxformatviewer_ui)
    target_include_directories(xxformatviewer_ui PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(xxformatviewer_ui PUBLIC xxformatviewer xxwidgets::xxwidgets)
    xxformatviewer_configure(xxformatviewer_ui)
endif()

# ------------------------------------------------------------------ tests

if(XXFORMATVIEWER_BUILD_TESTS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/private_tests/test_document.c")
    enable_testing()
    add_executable(xxformatviewer_tests private_tests/test_document.c)
    target_link_libraries(xxformatviewer_tests PRIVATE xxformatviewer)
    xxformatviewer_configure(xxformatviewer_tests)
    # A real file: notepad.exe on Windows (the test's own 25 MB executable
    # takes minutes to scan), else the test executable itself.
    set(XXFORMATVIEWER_TEST_FILE "" CACHE FILEPATH "File the library test opens (empty: a default)")
    set(_xxfv_test_file "${XXFORMATVIEWER_TEST_FILE}")
    if(NOT _xxfv_test_file AND WIN32 AND EXISTS "C:/Windows/System32/notepad.exe")
        set(_xxfv_test_file "C:/Windows/System32/notepad.exe")
    endif()
    if(NOT _xxfv_test_file)
        set(_xxfv_test_file "$<TARGET_FILE:xxformatviewer_tests>")
    endif()
    add_test(NAME xxformatviewer.document COMMAND xxformatviewer_tests "${CMAKE_BINARY_DIR}/tests" "${_xxfv_test_file}")
    set_tests_properties(xxformatviewer.document PROPERTIES TIMEOUT 600)
    file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
endif()

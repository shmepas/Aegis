cmake_minimum_required(VERSION 3.20)

project(Aegis VERSION 0.1.0 LANGUAGES C)

include(CheckLanguage)
check_language(CXX)
if(CMAKE_CXX_COMPILER)
    enable_language(CXX)
    set(CMAKE_CXX_STANDARD 20)
    set(CMAKE_CXX_STANDARD_REQUIRED ON)
    set(CMAKE_CXX_EXTENSIONS OFF)
    find_package(Qt6 6.8 QUIET COMPONENTS Core Widgets Concurrent)
endif()

if(Qt6_FOUND)
    add_library(aegis_core
        analysis/file/file_scanner.cpp
        detection/signatures/signature_database.cpp
        response/quarantine/quarantine_store.cpp
    )
    target_include_directories(aegis_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(aegis_core PUBLIC Qt6::Core)

    add_executable(aegis_cli cli/main.cpp)
    target_link_libraries(aegis_cli PRIVATE aegis_core)

    if(WIN32)
        qt_add_executable(aegis WIN32 gui/qt/main.cpp)
    else()
        qt_add_executable(aegis gui/qt/main.cpp)
    endif()
    target_link_libraries(aegis PRIVATE aegis_core Qt6::Widgets Qt6::Concurrent)

    file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/signatures)
    file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/engine)
    file(COPY assets/icons DESTINATION ${CMAKE_CURRENT_BINARY_DIR})
    configure_file(detection/signatures/sha256.txt
        ${CMAKE_CURRENT_BINARY_DIR}/signatures/sha256.txt COPYONLY)
    configure_file(detection/signatures/THREAT-SIGNATURES-NOTICE.md
        ${CMAKE_CURRENT_BINARY_DIR}/signatures/THREAT-SIGNATURES-NOTICE.md COPYONLY)
    configure_file(detection/signatures/THREAT-SIGNATURES-LICENSE.txt
        ${CMAKE_CURRENT_BINARY_DIR}/signatures/THREAT-SIGNATURES-LICENSE.txt COPYONLY)
    configure_file(detection/yara/compiled_rules.yarc
        ${CMAKE_CURRENT_BINARY_DIR}/engine/rules.yarc COPYONLY)
    if(WIN32)
        configure_file(tools/yara/win64/yara64.exe
            ${CMAKE_CURRENT_BINARY_DIR}/engine/yara64.exe COPYONLY)
        configure_file(tools/yara/UPSTREAM-LICENSE.txt
            ${CMAKE_CURRENT_BINARY_DIR}/engine/YARA-LICENSE.txt COPYONLY)
    endif()

    if(MSVC)
        target_compile_options(aegis_core PRIVATE /W4 /utf-8)
        target_compile_options(aegis_cli PRIVATE /W4 /utf-8)
        target_compile_options(aegis PRIVATE /W4 /utf-8)
    else()
        target_compile_options(aegis_core PRIVATE -Wall -Wextra -Wpedantic)
        target_compile_options(aegis_cli PRIVATE -Wall -Wextra -Wpedantic)
        target_compile_options(aegis PRIVATE -Wall -Wextra -Wpedantic)
    endif()
elseif(WIN32)
    message(FATAL_ERROR "Для Windows GUI необходимы C++20 и Qt 6.8+ (Core, Widgets, Concurrent).")
else()
    message(STATUS "Qt не найден: собираются только доступные платформенные службы.")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(aegis_fanotify_guard platform/linux/aegis_fanotify_guard.c)
    target_compile_options(aegis_fanotify_guard PRIVATE -Wall -Wextra -Wpedantic)
    enable_testing()
    add_test(NAME aegis_linux_sha256 COMMAND aegis_fanotify_guard --self-test)
endif()

if(WIN32)
    find_program(AEGIS_POWERSHELL_EXECUTABLE NAMES pwsh powershell REQUIRED)
    add_custom_target(aegis_windows_minifilter
        COMMAND "${AEGIS_POWERSHELL_EXECUTABLE}" -NoProfile -ExecutionPolicy Bypass
            -File "${CMAKE_CURRENT_SOURCE_DIR}/tools/windows/build_minifilter.ps1"
            -Configuration "$<IF:$<CONFIG:Release>,Release,Debug>"
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        COMMENT "Сборка Windows minifilter и службы наблюдения через MSVC/WDK"
        VERBATIM
    )
endif()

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
    enable_testing()

    add_library(aegis_core
        analysis/process/graph_physics.cpp
        analysis/file/file_scanner.cpp
        monitoring/windows/process/process_termination.cpp
        detection/signatures/signature_database.cpp
        response/quarantine/quarantine_store.cpp
    )
    target_include_directories(aegis_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(aegis_core PUBLIC Qt6::Core)

    add_executable(aegis_file_scanner_test tests/analysis/file_scanner_test.cpp)
    target_link_libraries(aegis_file_scanner_test PRIVATE aegis_core)
    add_test(NAME aegis_file_scanner_contract COMMAND aegis_file_scanner_test)

    add_executable(aegis_quarantine_store_test tests/response/quarantine_store_test.cpp)
    target_link_libraries(aegis_quarantine_store_test PRIVATE aegis_core)
    add_test(NAME aegis_quarantine_store_contract COMMAND aegis_quarantine_store_test)

    add_executable(aegis_graph_physics_test tests/analysis/graph_physics_test.cpp)
    target_link_libraries(aegis_graph_physics_test PRIVATE aegis_core)
    add_test(NAME aegis_graph_physics_contract COMMAND aegis_graph_physics_test)
    if(WIN32)
        add_library(aegis_installer_core installer/core/install_transaction.cpp)
        target_include_directories(aegis_installer_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
        target_link_libraries(aegis_installer_core PRIVATE advapi32)

        add_executable(aegis_setup_ui WIN32 installer/qt/setup_ui.cpp)
        target_sources(aegis_setup_ui PRIVATE installer/windows/as_invoker.rc)
        set_target_properties(aegis_setup_ui PROPERTIES OUTPUT_NAME "AegisSetupUi")
        target_link_libraries(aegis_setup_ui PRIVATE aegis_installer_core Qt6::Widgets shell32 ole32)

        add_executable(aegis_uninstall WIN32 installer/windows/uninstaller.cpp)
        target_sources(aegis_uninstall PRIVATE installer/windows/as_invoker.rc)
        set_target_properties(aegis_uninstall PROPERTIES OUTPUT_NAME "AegisUninstall")
        target_link_libraries(aegis_uninstall PRIVATE aegis_installer_core shell32 ole32)

        if(MINGW)
            target_link_options(aegis_uninstall PRIVATE -static -static-libgcc -static-libstdc++)
        elseif(MSVC)
            target_compile_options(aegis_uninstall PRIVATE $<$<CONFIG:Release>:/MT> $<$<CONFIG:Debug>:/MTd>)
        endif()


        add_executable(aegis_setup_bootstrap WIN32 installer/windows/bootstrap.cpp installer/windows/bootstrap.rc)
        target_link_libraries(aegis_setup_bootstrap PRIVATE shell32 ole32)
        if(MINGW)
            target_link_options(aegis_setup_bootstrap PRIVATE -static -static-libgcc -static-libstdc++)
        elseif(MSVC)
            target_compile_options(aegis_setup_bootstrap PRIVATE $<$<CONFIG:Release>:/MT> $<$<CONFIG:Debug>:/MTd>)
        endif()
        set_target_properties(aegis_setup_bootstrap PROPERTIES OUTPUT_NAME "AegisSetup")

        add_executable(aegis_install_transaction_test tests/installer/install_transaction_test.cpp)
        target_link_libraries(aegis_install_transaction_test PRIVATE aegis_installer_core)
        add_test(NAME aegis_install_transaction_contract COMMAND aegis_install_transaction_test)

        add_executable(aegis_process_termination_test tests/monitoring/process_termination_test.cpp)
        target_link_libraries(aegis_process_termination_test PRIVATE aegis_core)
        add_test(NAME aegis_process_termination_contract COMMAND aegis_process_termination_test)

        if(MSVC)
            foreach(target aegis_installer_core aegis_setup_ui aegis_uninstall aegis_setup_bootstrap)
                target_compile_options(${target} PRIVATE /utf-8)
            endforeach()
        endif()
    endif()

    add_executable(aegis_cli cli/main.cpp)
    target_link_libraries(aegis_cli PRIVATE aegis_core)

    if(WIN32)
        qt_add_executable(aegis WIN32 gui/qt/main.cpp gui/qt/main_window.cpp
            gui/qt/pages/overview_page.cpp
            gui/qt/pages/scan_page.cpp
            gui/qt/pages/process_page.cpp
            gui/qt/pages/quarantine_page.cpp
            gui/qt/pages/intel_page.cpp
            gui/qt/pages/monitor_page.cpp
            gui/qt/pages/settings_page.cpp
            monitoring/windows/process/process_snapshot.cpp)
    else()
        qt_add_executable(aegis gui/qt/main.cpp gui/qt/main_window.cpp
            gui/qt/pages/overview_page.cpp
            gui/qt/pages/scan_page.cpp
            gui/qt/pages/process_page.cpp
            gui/qt/pages/quarantine_page.cpp
            gui/qt/pages/intel_page.cpp
            gui/qt/pages/monitor_page.cpp
            gui/qt/pages/settings_page.cpp
            monitoring/windows/process/process_snapshot.cpp)
    endif()
    target_link_libraries(aegis PRIVATE aegis_core Qt6::Widgets Qt6::Concurrent)
    if(WIN32)
        target_link_libraries(aegis PRIVATE iphlpapi ws2_32)
        target_sources(aegis PRIVATE gui/qt/aegis.rc)
        find_program(AEGIS_WINDEPLOYQT_EXECUTABLE NAMES windeployqt.exe
            HINTS "${Qt6_DIR}/../../../bin" REQUIRED)
        add_custom_command(TARGET aegis POST_BUILD
            COMMAND "${AEGIS_WINDEPLOYQT_EXECUTABLE}" --compiler-runtime --no-translations "$<TARGET_FILE:aegis>"
            COMMENT "Копирование Qt DLL и плагинов рядом с Aegis"
            VERBATIM)
        add_custom_command(TARGET aegis_setup_ui POST_BUILD
            COMMAND "${AEGIS_WINDEPLOYQT_EXECUTABLE}" --compiler-runtime --no-translations "$<TARGET_FILE:aegis_setup_ui>"
            COMMENT "Копирование Qt DLL и плагинов для установщика"
            VERBATIM)
    endif()

    file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/signatures)
    file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/engine)
    file(COPY assets/icons DESTINATION ${CMAKE_CURRENT_BINARY_DIR})
    file(COPY assets/installer DESTINATION ${CMAKE_CURRENT_BINARY_DIR}/assets)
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
        foreach(target aegis_core aegis_cli aegis)
            target_compile_options(${target} PRIVATE $<$<CONFIG:Release>:/O2> /GS /Gy /Gw)
        endforeach()
        foreach(target aegis_cli aegis)
            target_link_options(${target} PRIVATE $<$<CONFIG:Release>:/OPT:REF> $<$<CONFIG:Release>:/OPT:ICF> /DYNAMICBASE /NXCOMPAT /INCREMENTAL:NO)
        endforeach()
    elseif(MINGW)
        foreach(target aegis_core aegis_cli aegis)
            target_compile_options(${target} PRIVATE -fstack-protector-strong -ffunction-sections -fdata-sections -fvisibility=hidden)
        endforeach()
        foreach(target aegis_cli aegis)
            target_link_options(${target} PRIVATE $<$<CONFIG:Release>:-Wl,--gc-sections> $<$<CONFIG:Release>:-Wl,--dynamicbase> $<$<CONFIG:Release>:-Wl,--nxcompat> $<$<CONFIG:Release>:-s>)
        endforeach()
    else()
        foreach(target aegis_core aegis_cli aegis)
            target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -fstack-protector-strong -ffunction-sections -fdata-sections -fvisibility=hidden)
        endforeach()
        foreach(target aegis_cli aegis)
            target_link_options(${target} PRIVATE $<$<CONFIG:Release>:-Wl,--gc-sections> $<$<CONFIG:Release>:-Wl,-z,relro> $<$<CONFIG:Release>:-Wl,-z,now> $<$<CONFIG:Release>:-Wl,-z,noexecstack> $<$<CONFIG:Release>:-s>)
        endforeach()
    endif()
elseif(WIN32)
    message(FATAL_ERROR "Не найден подходящий Qt 6.8+. Комплект Qt должен соответствовать компилятору: для mingw_64 используйте -G \"MinGW Makefiles\", для msvc2022_64 — Visual Studio.")
else()
    message(STATUS "Qt не найден: собираются только доступные платформенные службы.")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(aegis_fanotify_guard platform/linux/aegis_fanotify_guard.c)
    target_compile_options(aegis_fanotify_guard PRIVATE -Wall -Wextra -Wpedantic -fstack-protector-strong -ffunction-sections -fdata-sections -fvisibility=hidden)
    target_link_options(aegis_fanotify_guard PRIVATE $<$<CONFIG:Release>:-Wl,--gc-sections> $<$<CONFIG:Release>:-Wl,-z,relro> $<$<CONFIG:Release>:-Wl,-z,now> $<$<CONFIG:Release>:-Wl,-z,noexecstack> $<$<CONFIG:Release>:-s>)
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
cmake_minimum_required(VERSION 3.20)
project(CyberGuard VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

# Find Qt6 components
find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets Sql Network)

# Core Sources
set(CORE_SOURCES
    src/persistence/DatabaseManager.h
    src/persistence/DatabaseManager.cpp
    src/data_structs/CustomHashTable.h
    src/data_structs/CustomHashTable.cpp
    src/data_structs/BinaryMaxHeap.h
    src/data_structs/BinaryMaxHeap.cpp
    src/data_structs/CustomDirectedGraph.h
    src/data_structs/CustomDirectedGraph.cpp
    src/data_structs/CustomLinkedList.h
    src/data_structs/CustomAlgorithms.h
    src/domain/VulnerabilityEngine.h
    src/domain/VulnerabilityEngine.cpp
    src/domain/UrlScanner.h
    src/domain/UrlScanner.cpp
    src/domain/FileScanner.h
    src/domain/FileScanner.cpp
    src/domain/DeviceScanner.h
    src/domain/DeviceScanner.cpp
    src/domain/CveLookupService.h
    src/domain/CveLookupService.cpp
    src/domain/models/Vulnerability.h
    src/domain/models/Asset.h
    src/domain/models/Remediation.h
    src/domain/models/AuditLog.h
)

# 1. Main CyberGuard Desktop Application
add_executable(CyberGuard
    src/main.cpp
    resources.qrc
    ${CORE_SOURCES}
    src/ui/LanguageManager.h
    src/ui/LanguageManager.cpp
    src/ui/MainWindow.h
    src/ui/MainWindow.cpp
    src/ui/UrlScannerDialog.h
    src/ui/UrlScannerDialog.cpp
    src/ui/AuditLogDialog.h
    src/ui/AuditLogDialog.cpp
    src/ui/AttackPathDialog.h
    src/ui/AttackPathDialog.cpp
    src/ui/VulnerabilityDialog.h
    src/ui/VulnerabilityDialog.cpp
    src/ui/DeviceScannerDialog.h
    src/ui/DeviceScannerDialog.cpp
    src/ui/CveLookupDialog.h
    src/ui/CveLookupDialog.cpp
)

target_link_libraries(CyberGuard PRIVATE
    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
    Qt6::Sql
    Qt6::Network
)

target_include_directories(CyberGuard PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

# 2. Academic Data Structures Test Suite (Pure C++ / Non-GUI)
add_executable(test_data_structures
    tests/test_data_structures.cpp
    src/data_structs/CustomHashTable.h
    src/data_structs/CustomHashTable.cpp
    src/data_structs/BinaryMaxHeap.h
    src/data_structs/BinaryMaxHeap.cpp
    src/data_structs/CustomDirectedGraph.h
    src/data_structs/CustomDirectedGraph.cpp
    src/data_structs/CustomLinkedList.h
    src/data_structs/CustomAlgorithms.h
)

target_include_directories(test_data_structures PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

# Post-build windeployqt for runtime deployment
if(WIN32)
    get_target_property(_qmake_executable Qt6::qmake IMPORTED_LOCATION)
    get_filename_component(_qt_bin_dir "${_qmake_executable}" DIRECTORY)
    find_program(WINDEPLOYQT_EXE windeployqt HINTS "${_qt_bin_dir}")
    if(WINDEPLOYQT_EXE)
        add_custom_command(TARGET CyberGuard POST_BUILD
            COMMAND "${WINDEPLOYQT_EXE}"
                    --no-compiler-runtime
                    --no-translations
                    --no-system-d3d-compiler
                    "$<TARGET_FILE:CyberGuard>"
            COMMENT "Running windeployqt to deploy runtime DLLs..."
        )
        set(_qt_ar_qm "${_qt_bin_dir}/../translations/qtbase_ar.qm")
        if(EXISTS "${_qt_ar_qm}")
            add_custom_command(TARGET CyberGuard POST_BUILD
                COMMAND "${CMAKE_COMMAND}" -E make_directory "$<TARGET_FILE_DIR:CyberGuard>/translations"
                COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${_qt_ar_qm}" "$<TARGET_FILE_DIR:CyberGuard>/translations/qtbase_ar.qm"
                COMMENT "Deploying Arabic Qt base translations..."
            )
        endif()
    endif()
endif()

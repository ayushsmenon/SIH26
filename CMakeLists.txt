# CMakeLists.txt
cmake_minimum_required(VERSION 3.16)
project(SecureErasureForensicTool CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include_directories(
    Common
    DriveEraserModule
    FileEraserModule
    FileCarverModule
)

file(GLOB_RECURSE COMMON_SRC "Common/*.cpp")
file(GLOB_RECURSE DRIVE_SRC "DriveEraserModule/*.cpp")
file(GLOB_RECURSE FILE_SRC "FileEraserModule/*.cpp")
file(GLOB_RECURSE CARVER_SRC "FileCarverModule/*.cpp")

add_executable(DriveEraser
    main.cpp
    ${COMMON_SRC}
    ${DRIVE_SRC}
    ${FILE_SRC}
    ${CARVER_SRC}
)

target_link_libraries(DriveEraser PRIVATE gdi32 comctl32 comdlg32 shlwapi ole32 shell32)
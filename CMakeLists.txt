# CMakeLists.txt for PRAG - Privacy-Preserving RAG
cmake_minimum_required(VERSION 3.14)
project(prag VERSION 1.0.0 LANGUAGES CXX)

# C++ standard
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Find SEAL library
find_package(SEAL REQUIRED)

# Include directories
include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${SEAL_INCLUDE_DIRS}
)

# Compiler flags
if(MSVC)
    add_compile_options(/W4 /O2)
else()
    add_compile_options(-Wall -Wextra -O2)
endif()

# ============================================
# Common library
# ============================================
add_library(prag_common
    src/common/config.cpp
    src/common/types.cpp
    src/common/chebyshev.cpp
    src/common/mode_switch.cpp
)
target_link_libraries(prag_common SEAL::seal)

# ============================================
# Client library
# ============================================
add_library(prag_client
    src/client/crypto_utils.cpp
)
target_link_libraries(prag_client prag_common SEAL::seal)

# ============================================
# Server library
# ============================================
add_library(prag_server
    src/server/homomorphic_ops.cpp
    src/server/retrieval_prag1.cpp
    src/server/retrieval_prag2.cpp
    src/server/update_prag1.cpp
    src/server/update_prag2.cpp
)
target_link_libraries(prag_server prag_common SEAL::seal)

# ============================================
# Client executable
# ============================================
add_executable(prag_client_exe src/main_client.cpp)
set_target_properties(prag_client_exe PROPERTIES OUTPUT_NAME prag_client)
target_link_libraries(prag_client_exe prag_client prag_common SEAL::seal)

# ============================================
# Server executable
# ============================================
add_executable(prag_server_exe src/main_server.cpp)
set_target_properties(prag_server_exe PROPERTIES OUTPUT_NAME prag_server)
target_link_libraries(prag_server_exe prag_server prag_client prag_common SEAL::seal)

# ============================================
# Tests (optional)
# ============================================
option(BUILD_TESTS "Build test executables" OFF)
if(BUILD_TESTS)
    add_executable(test_crypto tests/test_crypto.cpp)
    target_link_libraries(test_crypto prag_client prag_common SEAL::seal)
    
    add_executable(test_retrieval tests/test_retrieval.cpp)
    target_link_libraries(test_retrieval prag_server prag_client prag_common SEAL::seal)
endif()

# ============================================
# Install
# ============================================
install(TARGETS prag_client prag_server prag_client_exe prag_server_exe
    RUNTIME DESTINATION bin
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
)

install(DIRECTORY include/ DESTINATION include)
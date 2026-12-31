cmake_minimum_required(VERSION 3.20)
project(ft LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Qt6 REQUIRED COMPONENTS Core Widgets)
find_package(GTest REQUIRED)
find_package(SQLite3 REQUIRED)

# ============================================================
# Dependencies
# ============================================================

find_package(OpenSSL REQUIRED)

if(WIN32)
    find_package(unofficial-sodium CONFIG REQUIRED)
    find_package(asio CONFIG REQUIRED)

    set(FT_SODIUM_TARGET unofficial-sodium::sodium)
    set(FT_ASIO_TARGET asio::asio)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(SODIUM REQUIRED libsodium)
    find_path(ASIO_INCLUDE_DIR asio.hpp REQUIRED)
    find_package(Threads REQUIRED)
endif()

# ============================================================
# Common
# ============================================================

add_library(ft_common STATIC
    src_common/transport/endpoint.cpp
    src_common/transport/tcp/tcp_listener.cpp
    src_common/transport/tcp/tcp_transport.cpp
    src_common/transport/tcp/tcp_connector.cpp
    src_common/transport/tls/tls_transport.cpp
    src_common/transport/tls/tls_listener.cpp
    src_common/transport/tls/tls_context.cpp
    src_common/transport/tls/tls_connector.cpp

    src_common/infra/crypto/sodium_crypto.cpp
    src_common/domain/value/peer_id.cpp
)

target_include_directories(ft_common
    PUBLIC
        ${CMAKE_SOURCE_DIR}/src_common
)

if(WIN32)
    target_link_libraries(ft_common
        PUBLIC
            ${FT_ASIO_TARGET}
            OpenSSL::SSL
            OpenSSL::Crypto
    )

    target_compile_definitions(ft_common
        PUBLIC
            WIN32_LEAN_AND_MEAN
            _WIN32_WINNT=0x0A00
    )
else()
    target_include_directories(ft_common
        PUBLIC
            ${ASIO_INCLUDE_DIR}
    )

    target_link_libraries(ft_common
        PUBLIC
            Threads::Threads
            OpenSSL::SSL
            OpenSSL::Crypto
    )

    target_compile_definitions(ft_common
        PUBLIC
            ASIO_STANDALONE
            ASIO_NO_DEPRECATED
    )
endif()

# ============================================================
# Core
# ============================================================

add_library(ft_core STATIC
    src/infra/crypto/sodium_random.cpp
    src/infra/file_system/file_system.cpp
    src/infra/keystore/file_keystore.cpp
    src/infra/database/database.cpp
    src/infra/database/migrator.cpp
    src/infra/database/repositories/sqlite_peer_repository.cpp
    src/infra/database/repositories/sqlite_checkpoint_repository.cpp
    src/infra/database/repositories/sqlite_blocklist_repository.cpp
    src/infra/database/repositories/sqlite_history_repository.cpp
    src/infra/database/repositories/sqlite_log_repository.cpp

    src/domain/value/transfer_id.cpp
    src/domain/identity_service.cpp
    src/domain/fsm/session_fsm.cpp
    src/domain/fsm/transfer_fsm.cpp

    src/protocol/frame_codec.cpp
    src/protocol/noise_session.cpp
    src/protocol/discovery_packet.cpp

    src/transport/udp/udp_transport.cpp
)

target_include_directories(ft_core
    PUBLIC
        ${CMAKE_SOURCE_DIR}/src
)

target_link_libraries(ft_core
    PUBLIC
        ft_common
        Qt6::Core
        SQLite::SQLite3
)

if(WIN32)
    target_link_libraries(ft_core
        PUBLIC
            ${FT_SODIUM_TARGET}
    )

    target_include_directories(ft_core
        PUBLIC
            "${unofficial-sodium_DIR}/../../include"
    )
else()
    target_link_libraries(ft_core
        PUBLIC
            ${SODIUM_LIBRARIES}
    )

    target_include_directories(ft_core
        PUBLIC
            ${SODIUM_INCLUDE_DIRS}
    )
endif()

# ============================================================
# Server
# ============================================================

add_library(ft_server STATIC
    src_server/domain/fsm/connection_fsm.cpp
    src_server/domain/fsm/presence_fsm.cpp
    src_server/domain/fsm/rendezvous_fsm.cpp
    src_server/domain/fsm/relay_pipe_fsm.cpp

    src_server/protocol/relay_frame_codec.cpp
    src_server/protocol/relay_payloads.cpp

    src_server/app/peer_registry.cpp
    src_server/app/connection_manager.cpp
)

target_include_directories(ft_server
    PUBLIC
        ${CMAKE_SOURCE_DIR}/src_server
)

target_link_libraries(ft_server PUBLIC
    ft_common
)

# ============================================================
# Application
# ============================================================

add_executable(ft
    src/main.cpp
)

target_link_libraries(ft
    PRIVATE
        ft_core
        Qt6::Widgets
)

# ============================================================
# Tests
# ============================================================

enable_testing()
include(GoogleTest)

# Common tests

add_executable(test_common
    tests_common/transport/test_tcp.cpp
    tests_common/transport/test_tls.cpp
)

target_link_libraries(test_common
    PRIVATE
        ft_common
        GTest::gtest
        GTest::gtest_main
)

gtest_discover_tests(test_common)

# Infrastructure tests

add_executable(test_infra
    tests/infra/test_clock.cpp
    tests/infra/test_random.cpp
    tests/infra/test_crypto.cpp
    tests/infra/test_result.cpp
    tests/infra/test_file_system.cpp
    tests/infra/test_file_keystore.cpp
    tests/infra/test_database.cpp
    tests/infra/test_migrator.cpp
    tests/infra/test_repositories.cpp
)

target_link_libraries(test_infra
    PRIVATE
        ft_core
        GTest::gtest
        GTest::gtest_main
)

gtest_discover_tests(test_infra)

# Domain tests

add_executable(test_domain
    tests/domain/test_peer_id.cpp
    tests/domain/test_transfer_id.cpp
    tests/domain/test_identity_service.cpp
    tests/domain/test_session_fsm.cpp
)

target_link_libraries(test_domain
    PRIVATE
        ft_core
        GTest::gtest
        GTest::gtest_main
)

gtest_discover_tests(test_domain)

# Protocol tests

add_executable(test_protocol
    tests/protocol/test_message_type.cpp
    tests/protocol/test_frame_codec.cpp
    tests/protocol/test_noise.cpp
    tests/protocol/test_discovery_packet.cpp
)

target_link_libraries(test_protocol
    PRIVATE
        ft_core
        GTest::gtest
        GTest::gtest_main
)

gtest_discover_tests(test_protocol)

# Transport tests (existing UDP tests)

add_executable(test_transport
    tests/transport/test_udp.cpp
)

target_link_libraries(test_transport
    PRIVATE
        ft_core
        GTest::gtest
        GTest::gtest_main
)

gtest_discover_tests(test_transport)

# Server tests

add_executable(test_server
    tests_server/domain/test_connection_fsm.cpp
    tests_server/domain/test_presence_fsm.cpp
    tests_server/domain/test_rendezvous_fsm.cpp
    tests_server/domain/test_relay_pipe_fsm.cpp

    tests_server/protocol/test_relay_frame_codec.cpp

    tests_server/app/test_peer_registry.cpp
)

target_link_libraries(test_server
    PRIVATE
        ft_server
        GTest::gtest
        GTest::gtest_main
)

gtest_discover_tests(test_server)

cmake_minimum_required(VERSION 3.20)
project(ft LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Qt6 REQUIRED COMPONENTS Core Widgets)
find_package(GTest REQUIRED)
find_package(SQLite3 REQUIRED)

add_library(ft_core STATIC
    src/infra/crypto/sodium_random.cpp
    src/infra/crypto/sodium_crypto.cpp
    src/infra/file_system/file_system.cpp
    src/infra/keystore/file_keystore.cpp
    src/infra/database/database.cpp
    src/infra/database/migrator.cpp
    src/infra/database/repositories/sqlite_peer_repository.cpp
    src/infra/database/repositories/sqlite_checkpoint_repository.cpp
    src/infra/database/repositories/sqlite_blocklist_repository.cpp
    src/infra/database/repositories/sqlite_history_repository.cpp
    src/infra/database/repositories/sqlite_log_repository.cpp

    src/domain/value/peer_id.cpp
    src/domain/value/transfer_id.cpp
    src/domain/identity_service.cpp
    src/domain/fsm/session_fsm.cpp
    src/domain/fsm/transfer_fsm.cpp

    src/protocol/frame_codec.cpp
    src/protocol/noise_session.cpp
    src/protocol/discovery_packet.cpp

    src/transport/endpoint.cpp
    src/transport/tcp/tcp_listener.cpp
    src/transport/tcp/tcp_transport.cpp
    src/transport/tcp/tcp_connector.cpp
    src/transport/udp/udp_transport.cpp
)
target_include_directories(ft_core PUBLIC ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(ft_core PUBLIC Qt6::Core SQLite::SQLite3)

if(WIN32)
    # --- libsodium ---
    find_package(unofficial-sodium CONFIG REQUIRED)
    target_link_libraries(ft_core PUBLIC unofficial-sodium::sodium)
    target_include_directories(ft_core PUBLIC "${unofficial-sodium_DIR}/../../include")

    # --- Asio ---
    find_package(asio CONFIG REQUIRED)
    target_link_libraries(ft_core PUBLIC asio::asio)
    target_compile_definitions(ft_core PUBLIC WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00)
else()
    # --- libsodium ---
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(SODIUM REQUIRED libsodium)
    target_link_libraries(ft_core PUBLIC ${SODIUM_LIBRARIES})
    target_include_directories(ft_core PUBLIC ${SODIUM_INCLUDE_DIRS})

    # --- Asio ---
    find_path(ASIO_INCLUDE_DIR asio.hpp REQUIRED)
    find_package(Threads REQUIRED)
    target_include_directories(ft_core PUBLIC ${ASIO_INCLUDE_DIR})
    target_link_libraries(ft_core PUBLIC Threads::Threads)
    target_compile_definitions(ft_core PUBLIC ASIO_STANDALONE ASIO_NO_DEPRECATED)
endif()

add_executable(ft src/main.cpp)
target_link_libraries(ft PRIVATE ft_core Qt6::Widgets)

enable_testing()
include(GoogleTest)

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
target_link_libraries(test_infra PRIVATE ft_core GTest::gtest GTest::gtest_main)
gtest_discover_tests(test_infra)

add_executable(test_domain
    tests/domain/test_peer_id.cpp
    tests/domain/test_transfer_id.cpp
    tests/domain/test_identity_service.cpp
    tests/domain/test_session_fsm.cpp
)

target_link_libraries(test_domain PRIVATE ft_core GTest::gtest GTest::gtest_main)
gtest_discover_tests(test_domain)

add_executable(test_protocol
    tests/protocol/test_message_type.cpp
    tests/protocol/test_frame_codec.cpp
    tests/protocol/test_noise.cpp
    tests/protocol/test_discovery_packet.cpp
)

target_link_libraries(test_protocol PRIVATE ft_core GTest::gtest GTest::gtest_main)
gtest_discover_tests(test_protocol)

add_executable(test_transport
    tests/transport/test_tcp.cpp
    tests/transport/test_udp.cpp
)

target_link_libraries(test_transport PRIVATE ft_core GTest::gtest GTest::gtest_main)
gtest_discover_tests(test_transport)

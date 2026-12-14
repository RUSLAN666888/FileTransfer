#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <stop_token>

#include <gtest/gtest.h>

#include <asio/io_context.hpp>

#include "transport/endpoint.h"
#include "transport/udp/udp_transport.h"

using namespace transport;

Endpoint make_ipv4_loopback_endpoint(std::uint16_t port = 0)
{
    const std::array<std::uint8_t, 4> address{127, 0, 0, 1};

    const auto result = Endpoint::from_ipv4(address, port);

    EXPECT_TRUE(result);

    return result.value();
}

Endpoint make_ipv6_loopback_endpoint(std::uint16_t port = 0)
{
    const std::array<std::uint8_t, 16> address{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

    const auto result = Endpoint::from_ipv6(address, port);

    EXPECT_TRUE(result);

    return result.value();
}

TEST(AsioUdpTransportTest, BindIpv4Loopback)
{
    asio::io_context io_context;
    AsioUdpTransport transport(io_context);

    const auto result = transport.bind(make_ipv4_loopback_endpoint());

    ASSERT_TRUE(result);

    const auto local_endpoint = transport.local_endpoint();

    ASSERT_TRUE(local_endpoint);
    EXPECT_TRUE(local_endpoint.value().is_ipv4());
    EXPECT_NE(local_endpoint.value().port, 0);
}

TEST(AsioUdpTransportTest, BindIpv6Loopback)
{
    asio::io_context io_context;
    AsioUdpTransport transport(io_context);

    const auto result = transport.bind(make_ipv6_loopback_endpoint());

    if (!result)
    {
        GTEST_SKIP() << "IPv6 loopback is not available: " << result.error().message;
    }

    const auto local_endpoint = transport.local_endpoint();

    ASSERT_TRUE(local_endpoint);
    EXPECT_TRUE(local_endpoint.value().is_ipv6());
    EXPECT_NE(local_endpoint.value().port, 0);
}

TEST(AsioUdpTransportTest, BindFailsWhenCalledTwice)
{
    asio::io_context io_context;
    AsioUdpTransport transport(io_context);

    ASSERT_TRUE(transport.bind(make_ipv4_loopback_endpoint()));

    const auto result = transport.bind(make_ipv4_loopback_endpoint());

    EXPECT_FALSE(result);
}

TEST(AsioUdpTransportTest, BindFailsForUnsupportedAddressFamily)
{
    asio::io_context io_context;
    AsioUdpTransport transport(io_context);

    Endpoint endpoint;
    endpoint.address_family = static_cast<AddressFamily>(99);

    const auto result = transport.bind(endpoint);

    EXPECT_FALSE(result);
}

TEST(AsioUdpTransportTest, SendAndReceiveIpv4Datagram)
{
    asio::io_context io_context;

    AsioUdpTransport sender(io_context);
    AsioUdpTransport receiver(io_context);

    ASSERT_TRUE(sender.bind(make_ipv4_loopback_endpoint()));
    ASSERT_TRUE(receiver.bind(make_ipv4_loopback_endpoint()));

    const auto receiver_endpoint = receiver.local_endpoint();
    const auto sender_endpoint = sender.local_endpoint();

    ASSERT_TRUE(receiver_endpoint);
    ASSERT_TRUE(sender_endpoint);

    const std::array<std::uint8_t, 5> payload{0x10, 0x20, 0x30, 0x40, 0x50};

    std::array<std::uint8_t, 64> receive_buffer{};

    std::optional<infra::Result<UdpReceiveResult>> receive_result;
    std::optional<infra::Result<std::size_t>> send_result;

    receiver.async_receive_from(receive_buffer, {}, [&receive_result](infra::Result<UdpReceiveResult> result) { receive_result.emplace(std::move(result)); });

    sender.async_send_to(payload, receiver_endpoint.value(), {}, [&send_result](infra::Result<std::size_t> result) { send_result.emplace(std::move(result)); });

    io_context.run();

    ASSERT_TRUE(send_result.has_value());
    ASSERT_TRUE(receive_result.has_value());

    ASSERT_TRUE(*send_result);
    ASSERT_TRUE(*receive_result);

    EXPECT_EQ(send_result->value(), payload.size());
    EXPECT_EQ(receive_result->value().bytes_transferred, payload.size());

    EXPECT_TRUE(receive_result->value().remote_endpoint.is_ipv4());
    EXPECT_EQ(receive_result->value().remote_endpoint.port, sender_endpoint.value().port);

    EXPECT_TRUE(std::equal(payload.begin(), payload.end(), receive_buffer.begin()));
}

TEST(AsioUdpTransportTest, SendAndReceiveIpv6Datagram)
{
    asio::io_context io_context;

    AsioUdpTransport sender(io_context);
    AsioUdpTransport receiver(io_context);

    const auto sender_bind = sender.bind(make_ipv6_loopback_endpoint());

    if (!sender_bind)
    {
        GTEST_SKIP() << "IPv6 loopback is not available: " << sender_bind.error().message;
    }

    const auto receiver_bind = receiver.bind(make_ipv6_loopback_endpoint());

    if (!receiver_bind)
    {
        GTEST_SKIP() << "IPv6 loopback is not available: " << receiver_bind.error().message;
    }

    const auto receiver_endpoint = receiver.local_endpoint();

    ASSERT_TRUE(receiver_endpoint);

    const std::array<std::uint8_t, 4> payload{0xAA, 0xBB, 0xCC, 0xDD};

    std::array<std::uint8_t, 64> receive_buffer{};

    std::optional<infra::Result<UdpReceiveResult>> receive_result;
    std::optional<infra::Result<std::size_t>> send_result;

    receiver.async_receive_from(receive_buffer, {}, [&receive_result](infra::Result<UdpReceiveResult> result) { receive_result.emplace(std::move(result)); });

    sender.async_send_to(payload, receiver_endpoint.value(), {}, [&send_result](infra::Result<std::size_t> result) { send_result.emplace(std::move(result)); });

    io_context.run();

    ASSERT_TRUE(send_result.has_value());
    ASSERT_TRUE(receive_result.has_value());

    ASSERT_TRUE(*send_result);
    ASSERT_TRUE(*receive_result);

    EXPECT_EQ(send_result->value(), payload.size());
    EXPECT_EQ(receive_result->value().bytes_transferred, payload.size());
    EXPECT_TRUE(receive_result->value().remote_endpoint.is_ipv6());

    EXPECT_TRUE(std::equal(payload.begin(), payload.end(), receive_buffer.begin()));
}

TEST(AsioUdpTransportTest, SendZeroLengthDatagram)
{
    asio::io_context io_context;

    AsioUdpTransport sender(io_context);
    AsioUdpTransport receiver(io_context);

    ASSERT_TRUE(sender.bind(make_ipv4_loopback_endpoint()));
    ASSERT_TRUE(receiver.bind(make_ipv4_loopback_endpoint()));

    const auto receiver_endpoint = receiver.local_endpoint();

    ASSERT_TRUE(receiver_endpoint);

    std::array<std::uint8_t, 16> receive_buffer{};

    std::optional<infra::Result<UdpReceiveResult>> receive_result;
    std::optional<infra::Result<std::size_t>> send_result;

    receiver.async_receive_from(receive_buffer, {}, [&receive_result](infra::Result<UdpReceiveResult> result) { receive_result.emplace(std::move(result)); });

    sender.async_send_to(std::span<const std::uint8_t>{}, receiver_endpoint.value(), {},
                         [&send_result](infra::Result<std::size_t> result) { send_result.emplace(std::move(result)); });

    io_context.run();

    ASSERT_TRUE(send_result.has_value());
    ASSERT_TRUE(receive_result.has_value());

    ASSERT_TRUE(*send_result);
    ASSERT_TRUE(*receive_result);

    EXPECT_EQ(send_result->value(), 0);
    EXPECT_EQ(receive_result->value().bytes_transferred, 0);
}

TEST(AsioUdpTransportTest, SendFailsWhenAddressFamiliesDoNotMatch)
{
    asio::io_context io_context;
    AsioUdpTransport transport(io_context);

    ASSERT_TRUE(transport.bind(make_ipv4_loopback_endpoint()));

    const auto remote_endpoint = make_ipv6_loopback_endpoint();

    const std::array<std::uint8_t, 1> payload{0x42};

    bool handler_called = false;

    transport.async_send_to(payload, remote_endpoint, {},
                            [&handler_called](infra::Result<std::size_t> result)
                            {
                                handler_called = true;
                                EXPECT_FALSE(result);
                            });

    EXPECT_TRUE(handler_called);
}

TEST(AsioUdpTransportTest, ReceiveRejectsConcurrentOperation)
{
    asio::io_context io_context;
    AsioUdpTransport transport(io_context);

    ASSERT_TRUE(transport.bind(make_ipv4_loopback_endpoint()));

    std::array<std::uint8_t, 32> first_buffer{};
    std::array<std::uint8_t, 32> second_buffer{};

    bool first_handler_called = false;
    bool second_handler_called = false;

    transport.async_receive_from(first_buffer, {},
                                 [&first_handler_called](infra::Result<UdpReceiveResult> result)
                                 {
                                     first_handler_called = true;
                                     EXPECT_FALSE(result);
                                 });

    transport.async_receive_from(second_buffer, {},
                                 [&second_handler_called](infra::Result<UdpReceiveResult> result)
                                 {
                                     second_handler_called = true;
                                     EXPECT_FALSE(result);
                                 });

    EXPECT_TRUE(second_handler_called);

    transport.close();
    io_context.run();

    EXPECT_TRUE(first_handler_called);
}

TEST(AsioUdpTransportTest, SendRejectsConcurrentOperation)
{
    asio::io_context io_context;

    AsioUdpTransport sender(io_context);
    AsioUdpTransport receiver(io_context);

    ASSERT_TRUE(sender.bind(make_ipv4_loopback_endpoint()));
    ASSERT_TRUE(receiver.bind(make_ipv4_loopback_endpoint()));

    const auto receiver_endpoint = receiver.local_endpoint();
    ASSERT_TRUE(receiver_endpoint);

    const std::array<std::uint8_t, 4> payload = {0x01, 0x02, 0x03, 0x04};

    std::array<std::uint8_t, 4> receive_buffer{};

    bool receive_completed = false;
    bool first_send_completed = false;
    bool second_send_completed = false;

    std::optional<std::size_t> first_send_bytes;
    std::optional<bool> second_send_succeeded;

    receiver.async_receive_from(receive_buffer, {},
                                [&](infra::Result<UdpReceiveResult> result)
                                {
                                    ASSERT_TRUE(result);

                                    receive_completed = true;
                                });

    sender.async_send_to(payload, receiver_endpoint.value(), {},
                         [&](infra::Result<std::size_t> result)
                         {
                             first_send_completed = true;

                             ASSERT_TRUE(result);
                             first_send_bytes = result.value();
                         });

    sender.async_send_to(payload, receiver_endpoint.value(), {},
                         [&](infra::Result<std::size_t> result)
                         {
                             second_send_completed = true;
                             second_send_succeeded = static_cast<bool>(result);
                         });

    // The second send must be rejected because the first one is active.
    ASSERT_TRUE(second_send_completed);
    ASSERT_TRUE(second_send_succeeded.has_value());
    EXPECT_FALSE(*second_send_succeeded);

    io_context.run();

    EXPECT_TRUE(first_send_completed);
    ASSERT_TRUE(first_send_bytes.has_value());
    EXPECT_EQ(*first_send_bytes, payload.size());

    EXPECT_TRUE(receive_completed);
}

TEST(AsioUdpTransportTest, StopTokenCancelsPendingReceive)
{
    asio::io_context io_context;
    AsioUdpTransport transport(io_context);

    ASSERT_TRUE(transport.bind(make_ipv4_loopback_endpoint()));

    std::array<std::uint8_t, 32> receive_buffer{};

    std::stop_source stop_source;
    std::optional<infra::Result<UdpReceiveResult>> receive_result;

    transport.async_receive_from(receive_buffer, stop_source.get_token(), [&receive_result](infra::Result<UdpReceiveResult> result) { receive_result.emplace(std::move(result)); });

    stop_source.request_stop();

    io_context.run();

    ASSERT_TRUE(receive_result.has_value());
    EXPECT_FALSE(*receive_result);
}

TEST(AsioUdpTransportTest, CloseCancelsPendingReceive)
{
    asio::io_context io_context;
    AsioUdpTransport transport(io_context);

    ASSERT_TRUE(transport.bind(make_ipv4_loopback_endpoint()));

    std::array<std::uint8_t, 32> receive_buffer{};

    std::optional<infra::Result<UdpReceiveResult>> receive_result;

    transport.async_receive_from(receive_buffer, {}, [&receive_result](infra::Result<UdpReceiveResult> result) { receive_result.emplace(std::move(result)); });

    transport.close();

    io_context.run();

    ASSERT_TRUE(receive_result.has_value());
    EXPECT_FALSE(*receive_result);
}

TEST(AsioUdpTransportTest, OperationsFailAfterClose)
{
    asio::io_context io_context;
    AsioUdpTransport transport(io_context);

    ASSERT_TRUE(transport.bind(make_ipv4_loopback_endpoint()));

    transport.close();

    std::array<std::uint8_t, 8> buffer{};

    bool send_handler_called = false;
    bool receive_handler_called = false;

    transport.async_send_to(buffer, make_ipv4_loopback_endpoint(), {},
                            [&send_handler_called](infra::Result<std::size_t> result)
                            {
                                send_handler_called = true;
                                EXPECT_FALSE(result);
                            });

    transport.async_receive_from(buffer, {},
                                 [&receive_handler_called](infra::Result<UdpReceiveResult> result)
                                 {
                                     receive_handler_called = true;
                                     EXPECT_FALSE(result);
                                 });

    EXPECT_TRUE(send_handler_called);
    EXPECT_TRUE(receive_handler_called);
}

TEST(AsioUdpTransportTest, LocalEndpointFailsBeforeBind)
{
    asio::io_context io_context;
    AsioUdpTransport transport(io_context);

    const auto result = transport.local_endpoint();

    EXPECT_FALSE(result);
}

TEST(AsioUdpTransportTest, LocalEndpointFailsAfterClose)
{
    asio::io_context io_context;
    AsioUdpTransport transport(io_context);

    ASSERT_TRUE(transport.bind(make_ipv4_loopback_endpoint()));

    transport.close();

    const auto result = transport.local_endpoint();

    EXPECT_FALSE(result);
}

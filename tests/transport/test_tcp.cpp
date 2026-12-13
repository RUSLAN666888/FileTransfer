#include "transport/tcp/tcp_connector.h"
#include "transport/tcp/tcp_listener.h"

#include <gtest/gtest.h>

#include <asio/io_context.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <utility>

namespace
{

using transport::AddressFamily;
using transport::Endpoint;
using transport::ITransport;
using transport::ReadResult;
using transport::TcpConnector;
using transport::TcpListener;

Endpoint loopback_endpoint(std::uint16_t port)
{
    auto result = Endpoint::from_ipv4({127, 0, 0, 1}, port);
    if (!result)
        throw std::runtime_error(result.error().message);

    return std::move(result).value();
}

class TcpTransportIntegrationTest : public ::testing::Test
{
  protected:
    struct ConnectedPair
    {
        std::unique_ptr<ITransport> client;
        std::unique_ptr<ITransport> server;
    };

    bool connect_pair(ConnectedPair& pair, std::string& error)
    {
        auto opened = listener_.open(loopback_endpoint(0));
        if (!opened)
        {
            error = "listener.open(): " + opened.error().message;
            return false;
        }

        bool accept_completed = false;
        bool connect_completed = false;

        listener_.async_accept({},
                               [&pair, &accept_completed, &error](auto result)
                               {
                                   accept_completed = true;
                                   if (!result)
                                   {
                                       error = "async_accept(): " + result.error().message;
                                       return;
                                   }
                                   pair.server = std::move(result).value();
                               });

        connector_.async_connect(opened.value(), {},
                                 [&pair, &connect_completed, &error](auto result)
                                 {
                                     connect_completed = true;
                                     if (!result)
                                     {
                                         error = "async_connect(): " + result.error().message;
                                         return;
                                     }
                                     pair.client = std::move(result).value();
                                 });

        io_.run();

        if (!accept_completed || !connect_completed)
        {
            error = "accept/connect handler was not called";
            return false;
        }

        return pair.client && pair.server;
    }

    asio::io_context io_;
    TcpListener listener_{io_};
    TcpConnector connector_{io_};
};

TEST_F(TcpTransportIntegrationTest, ListenerBindsEphemeralPort)
{
    const auto opened = listener_.open(loopback_endpoint(0));

    ASSERT_TRUE(opened) << opened.error().message;
    EXPECT_NE(opened.value().port, 0);
    EXPECT_TRUE(opened.value().is_ipv4());
}

TEST_F(TcpTransportIntegrationTest, ListenerAcceptsConnectorConnection)
{
    ConnectedPair pair;
    std::string error;

    ASSERT_TRUE(connect_pair(pair, error)) << error;
    EXPECT_NE(pair.client, nullptr);
    EXPECT_NE(pair.server, nullptr);
}

TEST_F(TcpTransportIntegrationTest, TransfersBytesBetweenConnectedPeers)
{
    ConnectedPair pair;
    std::string error;
    ASSERT_TRUE(connect_pair(pair, error)) << error;

    io_.restart();

    const std::array<std::uint8_t, 6> sent{0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
    std::array<std::uint8_t, 32> received{};

    bool read_completed = false;
    bool write_completed = false;
    infra::Result<ReadResult> read_result{ReadResult{}};
    infra::Result<std::size_t> write_result{std::size_t{0}};

    pair.server->async_read_some(received, {},
                                 [&read_completed, &read_result](auto result)
                                 {
                                     read_completed = true;
                                     read_result = std::move(result);
                                 });

    pair.client->async_write_some(sent, {},
                                  [&write_completed, &write_result](auto result)
                                  {
                                      write_completed = true;
                                      write_result = std::move(result);
                                  });

    io_.run();

    ASSERT_TRUE(read_completed);
    ASSERT_TRUE(write_completed);
    ASSERT_TRUE(read_result) << read_result.error().message;
    ASSERT_TRUE(write_result) << write_result.error().message;

    const auto bytes_read = read_result.value().bytes_transferred;
    const auto bytes_written = write_result.value();

    EXPECT_GT(bytes_read, 0u);
    EXPECT_GT(bytes_written, 0u);
    EXPECT_LE(bytes_read, bytes_written);
    EXPECT_TRUE(std::equal(received.begin(), received.begin() + static_cast<std::ptrdiff_t>(bytes_read), sent.begin()));
}

TEST_F(TcpTransportIntegrationTest, PeerCloseIsReportedAsEof)
{
    ConnectedPair pair;
    std::string error;
    ASSERT_TRUE(connect_pair(pair, error)) << error;

    io_.restart();

    std::array<std::uint8_t, 16> buffer{};
    bool read_completed = false;
    infra::Result<ReadResult> read_result{ReadResult{}};

    pair.server->async_read_some(buffer, {},
                                 [&read_completed, &read_result](auto result)
                                 {
                                     read_completed = true;
                                     read_result = std::move(result);
                                 });

    pair.client->close();
    io_.run();

    ASSERT_TRUE(read_completed);
    ASSERT_TRUE(read_result) << read_result.error().message;
    EXPECT_TRUE(read_result.value().eof);
    EXPECT_EQ(read_result.value().bytes_transferred, 0u);
}

TEST_F(TcpTransportIntegrationTest, LocalCloseCancelsPendingRead)
{
    ConnectedPair pair;
    std::string error;
    ASSERT_TRUE(connect_pair(pair, error)) << error;

    io_.restart();

    std::array<std::uint8_t, 16> buffer{};
    bool read_completed = false;
    infra::Result<ReadResult> read_result{ReadResult{}};

    pair.server->async_read_some(buffer, {},
                                 [&read_completed, &read_result](auto result)
                                 {
                                     read_completed = true;
                                     read_result = std::move(result);
                                 });

    ASSERT_EQ(io_.poll_one(), 1u);
    pair.server->close();
    io_.run();

    EXPECT_TRUE(read_completed);
    EXPECT_FALSE(read_result);
}

TEST_F(TcpTransportIntegrationTest, StopTokenCancelsPendingRead)
{
    ConnectedPair pair;
    std::string error;
    ASSERT_TRUE(connect_pair(pair, error)) << error;

    io_.restart();

    std::array<std::uint8_t, 16> buffer{};
    std::stop_source cancellation;
    bool read_completed = false;
    infra::Result<ReadResult> read_result{ReadResult{}};

    pair.server->async_read_some(buffer, cancellation.get_token(),
                                 [&read_completed, &read_result](auto result)
                                 {
                                     read_completed = true;
                                     read_result = std::move(result);
                                 });

    // Run the posted initiation first, so cancellation happens while the
    // socket operation is outstanding rather than before it starts.
    ASSERT_EQ(io_.poll_one(), 1u);
    cancellation.request_stop();
    io_.run();

    ASSERT_TRUE(read_completed);
    EXPECT_FALSE(read_result);
}

TEST_F(TcpTransportIntegrationTest, SecondConcurrentReadIsRejected)
{
    ConnectedPair pair;
    std::string error;
    ASSERT_TRUE(connect_pair(pair, error)) << error;

    io_.restart();

    std::array<std::uint8_t, 8> first_buffer{};
    std::array<std::uint8_t, 8> second_buffer{};
    std::stop_source cancellation;

    bool first_completed = false;
    bool second_completed = false;
    infra::Result<ReadResult> first_result{ReadResult{}};
    infra::Result<ReadResult> second_result{ReadResult{}};

    pair.server->async_read_some(first_buffer, cancellation.get_token(),
                                 [&first_completed, &first_result](auto result)
                                 {
                                     first_completed = true;
                                     first_result = std::move(result);
                                 });

    pair.server->async_read_some(second_buffer, {},
                                 [&second_completed, &second_result](auto result)
                                 {
                                     second_completed = true;
                                     second_result = std::move(result);
                                 });

    // Initiate the first read and process the second request while the first
    // read is still pending.
    ASSERT_EQ(io_.poll_one(), 1u);
    ASSERT_EQ(io_.poll_one(), 1u);

    EXPECT_TRUE(second_completed);
    EXPECT_FALSE(second_result);

    cancellation.request_stop();
    io_.run();

    EXPECT_TRUE(first_completed);
    EXPECT_FALSE(first_result);
}

TEST_F(TcpTransportIntegrationTest, ListenerStopTokenCancelsPendingAccept)
{
    ASSERT_TRUE(listener_.open(loopback_endpoint(0)));

    std::stop_source cancellation;
    bool accept_completed = false;
    infra::Result<std::unique_ptr<ITransport>> accept_result{infra::Error{"handler has not run"}};

    listener_.async_accept(cancellation.get_token(),
                           [&accept_completed, &accept_result](auto result)
                           {
                               accept_completed = true;
                               accept_result = std::move(result);
                           });

    ASSERT_EQ(io_.poll_one(), 1u);
    cancellation.request_stop();
    io_.run();

    EXPECT_TRUE(accept_completed);
    EXPECT_FALSE(accept_result);
}

TEST_F(TcpTransportIntegrationTest, ClosingListenerCancelsPendingAccept)
{
    ASSERT_TRUE(listener_.open(loopback_endpoint(0)));

    bool accept_completed = false;
    infra::Result<std::unique_ptr<ITransport>> accept_result{infra::Error{"handler has not run"}};

    listener_.async_accept({},
                           [&accept_completed, &accept_result](auto result)
                           {
                               accept_completed = true;
                               accept_result = std::move(result);
                           });

    ASSERT_EQ(io_.poll_one(), 1u);
    listener_.close();
    io_.run();

    EXPECT_TRUE(accept_completed);
    EXPECT_FALSE(accept_result);
}

TEST_F(TcpTransportIntegrationTest, ConnectorRejectsUnsupportedAddressFamily)
{
    auto invalid_endpoint = loopback_endpoint(12345);
    invalid_endpoint.address_family = static_cast<AddressFamily>(0xFF);

    bool connect_completed = false;
    infra::Result<std::unique_ptr<ITransport>> connect_result{infra::Error{"handler has not run"}};

    connector_.async_connect(invalid_endpoint, {},
                             [&connect_completed, &connect_result](auto result)
                             {
                                 connect_completed = true;
                                 connect_result = std::move(result);
                             });

    io_.run();

    EXPECT_TRUE(connect_completed);
    EXPECT_FALSE(connect_result);
}

} // namespace

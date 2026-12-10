#include <asio.hpp>
#include <gtest/gtest.h>

TEST(AsioSmokeTest, CanBindLocalSocket)
{
    asio::io_context io;

    asio::ip::tcp::acceptor acceptor(io, asio::ip::tcp::endpoint(asio::ip::tcp::v4(), 0));

    EXPECT_TRUE(acceptor.is_open());
    EXPECT_GT(acceptor.local_endpoint().port(), 0);
}

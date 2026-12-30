#include "transport/tls/tls_listener.h"

#include <asio/dispatch.hpp>
#include <asio/error.hpp>
#include <asio/ip/address_v4.hpp>
#include <asio/ip/address_v6.hpp>
#include <asio/post.hpp>
#include <asio/ssl/stream.hpp>

#include <algorithm>
#include <functional>
#include <memory>

namespace transport
{
namespace
{

infra::Result<asio::ip::tcp::endpoint> to_asio_endpoint(const Endpoint& endpoint)
{
    if (endpoint.is_ipv4())
    {
        asio::ip::address_v4::bytes_type bytes{};
        std::copy_n(endpoint.address.begin(), bytes.size(), bytes.begin());
        return asio::ip::tcp::endpoint(asio::ip::address_v4(bytes), endpoint.port);
    }

    if (endpoint.is_ipv6())
    {
        asio::ip::address_v6::bytes_type bytes{};
        std::copy_n(endpoint.address.begin(), bytes.size(), bytes.begin());
        return asio::ip::tcp::endpoint(asio::ip::address_v6(bytes, endpoint.scope_id), endpoint.port);
    }

    return infra::Error{"Unsupported address family"};
}

infra::Result<Endpoint> from_asio_endpoint(const asio::ip::tcp::endpoint& endpoint)
{
    if (endpoint.address().is_v4())
    {
        const auto bytes = endpoint.address().to_v4().to_bytes();
        std::array<std::uint8_t, 4> address{};
        std::copy(bytes.begin(), bytes.end(), address.begin());
        return Endpoint::from_ipv4(address, endpoint.port());
    }

    const auto address_v6 = endpoint.address().to_v6();
    const auto bytes = address_v6.to_bytes();
    std::array<std::uint8_t, 16> address{};
    std::copy(bytes.begin(), bytes.end(), address.begin());
    return Endpoint::from_ipv6(address, endpoint.port(), address_v6.scope_id());
}

} // namespace

TlsListener::TlsListener(asio::io_context& io_context, std::shared_ptr<TlsContext> context)
    : io_context_(io_context), context_(std::move(context)), strand_(asio::make_strand(io_context)), acceptor_(strand_)
{
}

TlsListener::~TlsListener() { close(); }

infra::Result<Endpoint> TlsListener::open(const Endpoint& local_endpoint)
{
    if (!context_)
        return infra::Error{"TLS server context is not configured"};

    auto converted = to_asio_endpoint(local_endpoint);
    if (!converted)
        return infra::Error{converted.error().message};

    asio::error_code ec;
    acceptor_.open(converted.value().protocol(), ec);
    if (ec)
        return infra::Error{"Failed to open TLS acceptor: " + ec.message()};

    acceptor_.set_option(asio::ip::tcp::acceptor::reuse_address(true), ec);
    if (ec)
    {
        close();
        return infra::Error{"Failed to set reuse_address: " + ec.message()};
    }

    acceptor_.bind(converted.value(), ec);
    if (ec)
    {
        close();
        return infra::Error{"Failed to bind TLS acceptor: " + ec.message()};
    }

    acceptor_.listen(asio::socket_base::max_listen_connections, ec);
    if (ec)
    {
        close();
        return infra::Error{"Failed to listen for TLS connections: " + ec.message()};
    }

    auto local = acceptor_.local_endpoint(ec);
    if (ec)
    {
        close();
        return infra::Error{"Failed to query TLS listener endpoint: " + ec.message()};
    }

    close_requested_.store(false);
    return from_asio_endpoint(local);
}

void TlsListener::async_accept(std::stop_token cancellation_token, AcceptHandler handler)
{
    if (!handler)
        return;

    asio::dispatch(strand_,
                   [this, cancellation_token, handler = std::move(handler)]() mutable
                   {
                       if (close_requested_.load() || !acceptor_.is_open())
                       {
                           handler(infra::Error{"TLS listener is closed"});
                           return;
                       }
                       if (accept_pending_)
                       {
                           handler(infra::Error{"A TLS accept operation is already pending"});
                           return;
                       }
                       if (cancellation_token.stop_requested())
                       {
                           handler(infra::Error{"TLS accept cancelled"});
                           return;
                       }

                       accept_pending_ = true;
                       auto cancellation = std::make_shared<std::stop_callback<std::function<void()>>>(cancellation_token, [this] { close(); });

                       acceptor_.async_accept(
                           [this, handler = std::move(handler), cancellation](const asio::error_code& ec, asio::ip::tcp::socket socket) mutable
                           {
                               accept_pending_ = false;
                               if (ec)
                               {
                                   handler(infra::Error{ec.message()});
                                   return;
                               }

                               auto stream = std::make_shared<asio::ssl::stream<asio::ip::tcp::socket>>(std::move(socket), context_->native());

                               stream->async_handshake(asio::ssl::stream_base::server,
                                                       [this, stream, handler = std::move(handler), cancellation](const asio::error_code& handshake_ec) mutable
                                                       {
                                                           if (handshake_ec)
                                                           {
                                                               asio::error_code ignored;
                                                               stream->lowest_layer().close(ignored);
                                                               handler(infra::Error{"TLS server handshake failed: " + handshake_ec.message()});
                                                               return;
                                                           }
                                                           std::unique_ptr<ITransport> conn{new TlsTransport(context_, std::move(*stream))};
                                                           handler(std::move(conn));
                                                       });
                           });
                   });
}

void TlsListener::close() noexcept
{
    if (close_requested_.exchange(true))
        return;

    asio::dispatch(strand_,
                   [this]
                   {
                       asio::error_code ignored;
                       acceptor_.cancel(ignored);
                       acceptor_.close(ignored);
                   });
}

} // namespace transport

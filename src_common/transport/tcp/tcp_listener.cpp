#include "transport/tcp/tcp_listener.h"

#include "transport/tcp/tcp_transport.h"

#include <asio/bind_cancellation_slot.hpp>
#include <asio/cancellation_signal.hpp>
#include <asio/post.hpp>

#include <algorithm>
#include <functional>
#include <memory>
#include <string>
#include <utility>

namespace transport
{
namespace
{

using Tcp = asio::ip::tcp;

infra::Error make_error(const asio::error_code& ec) { return infra::Error{std::string(ec.category().name()) + ":" + std::to_string(ec.value()) + ": " + ec.message()}; }

bool to_asio_endpoint(const Endpoint& endpoint, Tcp::endpoint& result)
{
    if (endpoint.is_ipv4())
    {
        asio::ip::address_v4::bytes_type bytes{};
        std::copy_n(endpoint.address.begin(), bytes.size(), bytes.begin());
        result = Tcp::endpoint(asio::ip::address_v4(bytes), endpoint.port);
        return true;
    }

    if (endpoint.is_ipv6())
    {
        asio::ip::address_v6::bytes_type bytes{};
        std::copy_n(endpoint.address.begin(), bytes.size(), bytes.begin());
        result = Tcp::endpoint(asio::ip::address_v6(bytes, endpoint.scope_id), endpoint.port);
        return true;
    }

    return false;
}

Endpoint from_asio_endpoint(const Tcp::endpoint& endpoint)
{
    Endpoint result;
    result.port = endpoint.port();

    if (endpoint.address().is_v4())
    {
        result.address_family = AddressFamily::ipv4;
        const auto bytes = endpoint.address().to_v4().to_bytes();
        std::copy(bytes.begin(), bytes.end(), result.address.begin());
        result.scope_id = 0;
    }
    else
    {
        result.address_family = AddressFamily::ipv6;
        const auto address = endpoint.address().to_v6();
        const auto bytes = address.to_bytes();
        std::copy(bytes.begin(), bytes.end(), result.address.begin());
        result.scope_id = address.scope_id();
    }

    return result;
}

struct AcceptOperation
{
    explicit AcceptOperation(asio::any_io_executor executor) : socket(std::move(executor)) {}

    Tcp::socket socket;
    asio::cancellation_signal cancellation;
    std::unique_ptr<std::stop_callback<std::function<void()>>> stop_callback;
};

void bind_stop_token(std::stop_token token, const std::shared_ptr<AcceptOperation>& operation, asio::any_io_executor executor)
{
    if (!token.stop_possible())
        return;

    operation->stop_callback =
        std::make_unique<std::stop_callback<std::function<void()>>>(token,
                                                                    [weak_operation = std::weak_ptr<AcceptOperation>(operation), executor = std::move(executor)]() mutable
                                                                    {
                                                                        asio::post(executor,
                                                                                   [weak_operation]()
                                                                                   {
                                                                                       if (const auto locked = weak_operation.lock())
                                                                                           locked->cancellation.emit(asio::cancellation_type::terminal);
                                                                                   });
                                                                    });
}

} // namespace

TcpListener::TcpListener(asio::io_context& io_context) : strand_(asio::make_strand(io_context)), acceptor_(strand_) {}

TcpListener::~TcpListener()
{
    // Destruction with an outstanding accept is forbidden by the ownership
    // contract; close the native acceptor as a final synchronous safeguard.
    asio::error_code ignored;
    acceptor_.cancel(ignored);
    acceptor_.close(ignored);
}

infra::Result<Endpoint> TcpListener::open(const Endpoint& local_endpoint)
{
    if (acceptor_.is_open())
        return infra::Error{"TCP listener is already open"};

    Tcp::endpoint endpoint;
    if (!to_asio_endpoint(local_endpoint, endpoint))
        return infra::Error{"unsupported address family"};

    asio::error_code ec;
    acceptor_.open(endpoint.protocol(), ec);
    if (ec)
        return make_error(ec);

    acceptor_.set_option(Tcp::acceptor::reuse_address(true), ec);
    if (!ec)
        acceptor_.bind(endpoint, ec);
    if (!ec)
        acceptor_.listen(asio::socket_base::max_listen_connections, ec);

    if (ec)
    {
        asio::error_code ignored;
        acceptor_.close(ignored);
        return make_error(ec);
    }

    const auto bound_endpoint = acceptor_.local_endpoint(ec);
    if (ec)
    {
        asio::error_code ignored;
        acceptor_.close(ignored);
        return make_error(ec);
    }

    close_requested_.store(false, std::memory_order_release);
    return from_asio_endpoint(bound_endpoint);
}

void TcpListener::async_accept(std::stop_token cancellation_token, AcceptHandler handler)
{
    if (!handler)
        return;

    asio::post(strand_,
               [this, cancellation_token, handler = std::move(handler)]() mutable
               {
                   if (close_requested_.load(std::memory_order_acquire) || !acceptor_.is_open())
                   {
                       handler(infra::Error{"TCP listener is not open"});
                       return;
                   }

                   if (cancellation_token.stop_requested())
                   {
                       handler(infra::Error{"accept operation cancelled"});
                       return;
                   }

                   if (accept_pending_)
                   {
                       handler(infra::Error{"an accept operation is already pending"});
                       return;
                   }

                   accept_pending_ = true;
                   auto operation = std::make_shared<AcceptOperation>(strand_);
                   bind_stop_token(cancellation_token, operation, strand_);

                   acceptor_.async_accept(operation->socket,
                                          asio::bind_cancellation_slot(operation->cancellation.slot(),
                                                                       [this, operation, handler = std::move(handler)](const asio::error_code& ec) mutable
                                                                       {
                                                                           accept_pending_ = false;

                                                                           if (ec == asio::error::operation_aborted)
                                                                               handler(infra::Error{"accept operation cancelled or listener closed"});
                                                                           else if (ec)
                                                                               handler(make_error(ec));
                                                                           else
                                                                               handler(std::unique_ptr<ITransport>(new TcpTransport(std::move(operation->socket))));
                                                                       }));
               });
}

void TcpListener::close() noexcept
{
    if (close_requested_.exchange(true, std::memory_order_acq_rel))
        return;

    try
    {
        asio::dispatch(strand_,
                       [this]()
                       {
                           asio::error_code ignored;
                           acceptor_.cancel(ignored);
                           acceptor_.close(ignored);
                       });
    }
    catch (...)
    {
        // close() is noexcept. The destructor is the final cleanup fallback.
    }
}

} // namespace transport

#include "transport/tcp/tcp_connector.h"

#include "transport/tcp/tcp_transport.h"

#include <asio/bind_cancellation_slot.hpp>
#include <asio/cancellation_signal.hpp>
#include <asio/post.hpp>
#include <asio/strand.hpp>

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

struct ConnectOperation
{
    explicit ConnectOperation(asio::any_io_executor executor) : socket(std::move(executor)) {}

    Tcp::socket socket;
    asio::cancellation_signal cancellation;
    std::unique_ptr<std::stop_callback<std::function<void()>>> stop_callback;
};

void bind_stop_token(std::stop_token token, const std::shared_ptr<ConnectOperation>& operation, asio::any_io_executor executor)
{
    if (!token.stop_possible())
        return;

    operation->stop_callback =
        std::make_unique<std::stop_callback<std::function<void()>>>(token,
                                                                    [weak_operation = std::weak_ptr<ConnectOperation>(operation), executor = std::move(executor)]() mutable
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

TcpConnector::TcpConnector(asio::io_context& io_context) noexcept : io_context_(io_context) {}

void TcpConnector::async_connect(const Endpoint& remote_endpoint, std::stop_token cancellation_token, ConnectHandler handler)
{
    if (!handler)
        return;

    Tcp::endpoint endpoint;
    if (!to_asio_endpoint(remote_endpoint, endpoint))
    {
        asio::post(io_context_, [handler = std::move(handler)]() mutable { handler(infra::Error{"unsupported address family"}); });
        return;
    }

    auto strand = asio::make_strand(io_context_);

    if (cancellation_token.stop_requested())
    {
        asio::post(strand, [handler = std::move(handler)]() mutable { handler(infra::Error{"connection attempt cancelled"}); });
        return;
    }

    auto operation = std::make_shared<ConnectOperation>(strand);
    bind_stop_token(cancellation_token, operation, strand);

    operation->socket.async_connect(endpoint, asio::bind_cancellation_slot(operation->cancellation.slot(),
                                                                           [operation, handler = std::move(handler)](const asio::error_code& ec) mutable
                                                                           {
                                                                               if (ec == asio::error::operation_aborted)
                                                                                   handler(infra::Error{"connection attempt cancelled"});
                                                                               else if (ec)
                                                                                   handler(make_error(ec));
                                                                               else
                                                                                   handler(std::unique_ptr<ITransport>(new TcpTransport(std::move(operation->socket))));
                                                                           }));
}

} // namespace transport

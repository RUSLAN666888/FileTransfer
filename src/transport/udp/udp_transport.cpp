#include "transport/udp/udp_transport.h"

#include <algorithm>
#include <functional>
#include <memory>
#include <utility>

#include <asio/bind_cancellation_slot.hpp>
#include <asio/cancellation_signal.hpp>
#include <asio/error.hpp>
#include <asio/ip/udp.hpp>
#include <asio/post.hpp>

namespace transport
{
namespace
{

using Udp = asio::ip::udp;

infra::Result<Udp::endpoint> to_asio_endpoint(const Endpoint& endpoint)
{
    if (endpoint.is_ipv4())
    {
        asio::ip::address_v4::bytes_type address{};

        std::copy_n(endpoint.address.begin(), Endpoint::ipv4_address_size, address.begin());

        return Udp::endpoint(asio::ip::address_v4(address), endpoint.port);
    }

    if (endpoint.is_ipv6())
    {
        asio::ip::address_v6::bytes_type address{};

        std::copy_n(endpoint.address.begin(), Endpoint::ipv6_address_size, address.begin());

        return Udp::endpoint(asio::ip::address_v6(address, endpoint.scope_id), endpoint.port);
    }

    return infra::Error{"Unsupported UDP address family"};
}

infra::Result<Endpoint> from_asio_endpoint(const Udp::endpoint& endpoint)
{
    if (endpoint.address().is_v4())
    {
        return Endpoint::from_ipv4(endpoint.address().to_v4().to_bytes(), endpoint.port());
    }

    if (endpoint.address().is_v6())
    {
        const auto address = endpoint.address().to_v6();

        return Endpoint::from_ipv6(address.to_bytes(), endpoint.port(), address.scope_id());
    }

    return infra::Error{"Unsupported UDP address family"};
}

using StopCallback = std::stop_callback<std::function<void()>>;

struct SendOperation
{
    asio::cancellation_signal cancellation;
    std::unique_ptr<StopCallback> stop_callback;
};

struct ReceiveOperation
{
    asio::cancellation_signal cancellation;
    std::unique_ptr<StopCallback> stop_callback;
    Udp::endpoint remote_endpoint;
};

} // namespace

struct AsioUdpTransport::State
{
    explicit State(asio::io_context& io_context) : socket(io_context) {}

    Udp::socket socket;

    AddressFamily address_family = AddressFamily::ipv4;

    bool bound = false;
    bool send_active = false;
    bool receive_active = false;
    bool closed = false;
};

AsioUdpTransport::AsioUdpTransport(asio::io_context& io_context) : state_(std::make_shared<State>(io_context)) {}

AsioUdpTransport::~AsioUdpTransport() { close(); }

infra::Result<void> AsioUdpTransport::bind(const Endpoint& local_endpoint)
{
    auto& state = *state_;

    if (state.closed)
    {
        return infra::Error{"UDP transport is closed"};
    }

    if (state.bound || state.socket.is_open())
    {
        return infra::Error{"UDP socket is already bound"};
    }

    const auto asio_endpoint = to_asio_endpoint(local_endpoint);

    if (!asio_endpoint)
    {
        return asio_endpoint.error();
    }

    asio::error_code error;

    if (local_endpoint.is_ipv4())
    {
        state.socket.open(Udp::v4(), error);
    }
    else if (local_endpoint.is_ipv6())
    {
        state.socket.open(Udp::v6(), error);
    }
    else
    {
        return infra::Error{"Unsupported UDP address family"};
    }

    if (error)
    {
        return infra::Error{error.message()};
    }

    if (local_endpoint.is_ipv4())
    {
        state.socket.set_option(asio::socket_base::broadcast(true), error);

        if (error)
        {
            asio::error_code ignored;
            state.socket.close(ignored);

            return infra::Error{error.message()};
        }
    }

    state.socket.bind(asio_endpoint.value(), error);

    if (error)
    {
        asio::error_code ignored;
        state.socket.close(ignored);

        return infra::Error{error.message()};
    }

    state.address_family = local_endpoint.address_family;
    state.bound = true;

    return {};
}

void AsioUdpTransport::async_send_to(std::span<const std::uint8_t> buffer, const Endpoint& remote_endpoint, std::stop_token cancellation_token, UdpSendHandler handler)
{
    const auto state = state_;

    if (state->closed)
    {
        handler(infra::Error{"UDP transport is closed"});
        return;
    }

    if (!state->bound)
    {
        handler(infra::Error{"UDP socket is not bound"});
        return;
    }

    if (remote_endpoint.address_family != state->address_family)
    {
        handler(infra::Error{"Remote endpoint address family does not match the UDP socket"});
        return;
    }

    if (state->send_active)
    {
        handler(infra::Error{"A UDP send operation is already active"});
        return;
    }

    const auto asio_endpoint = to_asio_endpoint(remote_endpoint);

    if (!asio_endpoint)
    {
        handler(asio_endpoint.error());
        return;
    }

    state->send_active = true;

    auto operation = std::make_shared<SendOperation>();

    operation->stop_callback =
        std::make_unique<StopCallback>(cancellation_token, std::function<void()>(
                                                               [weak_state = std::weak_ptr<State>(state), weak_operation = std::weak_ptr<SendOperation>(operation)]()
                                                               {
                                                                   const auto current_state = weak_state.lock();
                                                                   const auto current_operation = weak_operation.lock();

                                                                   if (!current_state || !current_operation)
                                                                   {
                                                                       return;
                                                                   }

                                                                   asio::post(current_state->socket.get_executor(),
                                                                              [weak_operation]()
                                                                              {
                                                                                  if (const auto current = weak_operation.lock())
                                                                                  {
                                                                                      current->cancellation.emit(asio::cancellation_type::all);
                                                                                  }
                                                                              });
                                                               }));

    state->socket.async_send_to(asio::buffer(buffer.data(), buffer.size()), asio_endpoint.value(),
                                asio::bind_cancellation_slot(operation->cancellation.slot(),
                                                             [state, operation, handler = std::move(handler)](const asio::error_code& error, std::size_t bytes_transferred) mutable
                                                             {
                                                                 state->send_active = false;
                                                                 operation->stop_callback.reset();

                                                                 if (error)
                                                                 {
                                                                     handler(infra::Error{error.message()});
                                                                     return;
                                                                 }

                                                                 handler(bytes_transferred);
                                                             }));
}

void AsioUdpTransport::async_receive_from(std::span<std::uint8_t> buffer, std::stop_token cancellation_token, UdpReceiveHandler handler)
{
    const auto state = state_;

    if (state->closed)
    {
        handler(infra::Error{"UDP transport is closed"});
        return;
    }

    if (!state->bound)
    {
        handler(infra::Error{"UDP socket is not bound"});
        return;
    }

    if (buffer.empty())
    {
        handler(infra::Error{"UDP receive buffer must not be empty"});
        return;
    }

    if (state->receive_active)
    {
        handler(infra::Error{"A UDP receive operation is already active"});
        return;
    }

    state->receive_active = true;

    auto operation = std::make_shared<ReceiveOperation>();

    operation->stop_callback =
        std::make_unique<StopCallback>(cancellation_token, std::function<void()>(
                                                               [weak_state = std::weak_ptr<State>(state), weak_operation = std::weak_ptr<ReceiveOperation>(operation)]()
                                                               {
                                                                   const auto current_state = weak_state.lock();
                                                                   const auto current_operation = weak_operation.lock();

                                                                   if (!current_state || !current_operation)
                                                                   {
                                                                       return;
                                                                   }

                                                                   asio::post(current_state->socket.get_executor(),
                                                                              [weak_operation]()
                                                                              {
                                                                                  if (const auto current = weak_operation.lock())
                                                                                  {
                                                                                      current->cancellation.emit(asio::cancellation_type::all);
                                                                                  }
                                                                              });
                                                               }));

    state->socket.async_receive_from(
        asio::buffer(buffer.data(), buffer.size()), operation->remote_endpoint,
        asio::bind_cancellation_slot(operation->cancellation.slot(),
                                     [state, operation, handler = std::move(handler)](const asio::error_code& error, std::size_t bytes_transferred) mutable
                                     {
                                         state->receive_active = false;
                                         operation->stop_callback.reset();

                                         if (error)
                                         {
                                             handler(infra::Error{error.message()});
                                             return;
                                         }

                                         const auto remote_endpoint = from_asio_endpoint(operation->remote_endpoint);

                                         if (!remote_endpoint)
                                         {
                                             handler(remote_endpoint.error());
                                             return;
                                         }

                                         handler(UdpReceiveResult{bytes_transferred, remote_endpoint.value()});
                                     }));
}

void AsioUdpTransport::close() noexcept
{
    const auto state = state_;

    if (!state || state->closed)
    {
        return;
    }

    state->closed = true;
    state->bound = false;

    if (state->socket.is_open())
    {
        asio::error_code ignored;
        state->socket.close(ignored);
    }
}

infra::Result<Endpoint> AsioUdpTransport::local_endpoint() const
{
    const auto state = state_;

    if (state->closed)
    {
        return infra::Error{"UDP transport is closed"};
    }

    if (!state->bound)
    {
        return infra::Error{"UDP socket is not bound"};
    }

    asio::error_code error;
    const auto endpoint = state->socket.local_endpoint(error);

    if (error)
    {
        return infra::Error{error.message()};
    }

    return from_asio_endpoint(endpoint);
}

} // namespace transport

#ifndef TRANSPORT_I_TCP_LISTENER_H
#define TRANSPORT_I_TCP_LISTENER_H

#include <functional>
#include <memory>
#include <stop_token>

#include "infra/result.h"
#include "transport/endpoint.h"
#include "transport/tcp/i_transport.h"

namespace transport
{

class ITcpListener
{
  public:
    using AcceptHandler = std::function<void(infra::Result<std::unique_ptr<ITransport>>)>;

    virtual ~ITcpListener() = default;

    // Opens the listener on the specified local endpoint.
    // Port 0 allows the operating system to select an available port.
    virtual infra::Result<Endpoint> open(const Endpoint& local_endpoint) = 0;

    // Asynchronously accepts one incoming connection.
    // The operation completes exactly once through the handler.
    virtual void async_accept(std::stop_token cancellation_token, AcceptHandler handler) = 0;

    // Stops listening and cancels all pending accept operations.
    virtual void close() noexcept = 0;
};

} // namespace transport

#endif

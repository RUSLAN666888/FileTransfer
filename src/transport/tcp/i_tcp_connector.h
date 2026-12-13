#ifndef TRANSPORT_I_TCP_CONNECTOR_H
#define TRANSPORT_I_TCP_CONNECTOR_H

#include <functional>
#include <memory>
#include <stop_token>

#include "infra/result.h"
#include "transport/endpoint.h"
#include "transport/tcp/i_transport.h"

namespace transport
{

class ITcpConnector
{
  public:
    using ConnectHandler = std::function<void(infra::Result<std::unique_ptr<ITransport>>)>;

    virtual ~ITcpConnector() = default;

    // Establishes an outgoing TCP connection.
    // Cancellation is controlled through stop_token.
    // Connection deadlines are owned by the caller.
    virtual void async_connect(const Endpoint& remote_endpoint, std::stop_token cancellation_token, ConnectHandler handler) = 0;
};

} // namespace transport

#endif

#ifndef TRANSPORT_TLS_TLS_CONNECTOR_H
#define TRANSPORT_TLS_TLS_CONNECTOR_H

#include <asio/io_context.hpp>

#include <functional>
#include <memory>
#include <stop_token>

#include "infra/result.h"
#include "transport/endpoint.h"
#include "transport/tls/tls_context.h"
#include "transport/tls/tls_transport.h"

namespace transport
{

class TlsConnector final
{
  public:
    using ConnectHandler = std::function<void(infra::Result<std::unique_ptr<TlsTransport>>)>;

    TlsConnector(asio::io_context& io_context, std::shared_ptr<TlsContext> context);

    void async_connect(const Endpoint& remote_endpoint, std::stop_token cancellation_token, ConnectHandler handler);

  private:
    asio::io_context& io_context_;
    std::shared_ptr<TlsContext> context_;
};

} // namespace transport

#endif

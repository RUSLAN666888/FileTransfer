#ifndef TRANSPORT_TCP_TCP_CONNECTOR_H
#define TRANSPORT_TCP_TCP_CONNECTOR_H

#include <asio/io_context.hpp>

#include "transport/tcp/i_tcp_connector.h"

namespace transport
{

/// Standalone Asio implementation of ITcpConnector.
class TcpConnector final : public ITcpConnector
{
  public:
    explicit TcpConnector(asio::io_context& io_context) noexcept;

    void async_connect(const Endpoint& remote_endpoint, std::stop_token cancellation_token, ConnectHandler handler) override;

  private:
    asio::io_context& io_context_;
};

} // namespace transport

#endif

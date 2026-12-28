#include "transport/tls/tls_connector.h"

#include <asio/connect.hpp>
#include <asio/dispatch.hpp>
#include <asio/ip/address_v4.hpp>
#include <asio/ip/address_v6.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/ssl/stream.hpp>
#include <asio/strand.hpp>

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

} // namespace

TlsConnector::TlsConnector(asio::io_context& io_context, std::shared_ptr<TlsContext> context) : io_context_(io_context), context_(std::move(context)) {}

void TlsConnector::async_connect(const Endpoint& remote_endpoint, std::stop_token cancellation_token, ConnectHandler handler)
{
    if (!handler)
        return;
    if (!context_)
    {
        handler(infra::Error{"TLS client context is not configured"});
        return;
    }

    auto converted = to_asio_endpoint(remote_endpoint);
    if (!converted)
    {
        handler(infra::Error{converted.error().message});
        return;
    }

    auto strand = asio::make_strand(io_context_);
    auto socket = std::make_shared<asio::ip::tcp::socket>(strand);
    auto endpoint = converted.value();
    auto context = context_;

    auto cancellation = std::make_shared<std::stop_callback<std::function<void()>>>(cancellation_token,
                                                                                    [socket]
                                                                                    {
                                                                                        asio::dispatch(socket->get_executor(),
                                                                                                       [socket]
                                                                                                       {
                                                                                                           asio::error_code ignored;
                                                                                                           socket->cancel(ignored);
                                                                                                           socket->close(ignored);
                                                                                                       });
                                                                                    });

    if (cancellation_token.stop_requested())
    {
        handler(infra::Error{"TLS connection cancelled"});
        return;
    }

    socket->async_connect(endpoint,
                          [socket, context, handler = std::move(handler), cancellation](const asio::error_code& ec) mutable
                          {
                              if (ec)
                              {
                                  handler(infra::Error{ec.message()});
                                  return;
                              }

                              auto stream = std::make_shared<asio::ssl::stream<asio::ip::tcp::socket>>(std::move(*socket), context->native());

                              stream->async_handshake(asio::ssl::stream_base::client,
                                                      [stream, context, handler = std::move(handler), cancellation](const asio::error_code& handshake_ec) mutable
                                                      {
                                                          if (handshake_ec)
                                                          {
                                                              asio::error_code ignored;
                                                              stream->lowest_layer().close(ignored);
                                                              handler(infra::Error{"TLS client handshake failed: " + handshake_ec.message()});
                                                              return;
                                                          }

                                                          handler(std::unique_ptr<TlsTransport>(new TlsTransport(context, std::move(*stream))));
                                                      });
                          });
}

} // namespace transport

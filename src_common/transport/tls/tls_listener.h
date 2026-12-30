#ifndef TRANSPORT_TLS_TLS_LISTENER_H
#define TRANSPORT_TLS_TLS_LISTENER_H

#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/strand.hpp>

#include <atomic>
#include <memory>

#include "infra/result.h"
#include "transport/endpoint.h"
#include "transport/tls/i_tls_server.h"
#include "transport/tls/tls_context.h"
#include "transport/tls/tls_transport.h"

namespace transport
{

class TlsListener final : public ITlsServer
{
  public:
    TlsListener(asio::io_context& io_context, std::shared_ptr<TlsContext> context);
    ~TlsListener() override;

    TlsListener(const TlsListener&) = delete;
    TlsListener& operator=(const TlsListener&) = delete;
    TlsListener(TlsListener&&) = delete;
    TlsListener& operator=(TlsListener&&) = delete;

    infra::Result<Endpoint> open(const Endpoint& local_endpoint) override;
    void async_accept(std::stop_token cancellation_token, AcceptHandler handler) override;
    void close() noexcept override;

  private:
    using Strand = asio::strand<asio::io_context::executor_type>;

    asio::io_context& io_context_;
    std::shared_ptr<TlsContext> context_;
    Strand strand_;
    asio::ip::tcp::acceptor acceptor_;
    std::atomic_bool close_requested_{false};
    bool accept_pending_ = false;
};

} // namespace transport

#endif

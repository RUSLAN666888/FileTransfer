#ifndef TRANSPORT_I_TLS_SERVER_H
#define TRANSPORT_I_TLS_SERVER_H

#include <functional>
#include <memory>

#include "infra/result.h"
#include "transport/endpoint.h"
#include "transport/i_transport.h"

namespace transport
{

/// @brief Asynchronous server: accepts incoming connections.
///
/// Boundary between transport and app. ConnectionManager depends on this,
/// not on TlsListener.
///
/// The accepted connection is an ITransport: the TLS handshake has already
/// completed, the caller gets a ready byte stream.
class ITlsServer
{
  public:
    using AcceptHandler = std::function<void(infra::Result<std::unique_ptr<ITransport>>)>;

    ITlsServer() = default;
    virtual ~ITlsServer() = default;

    ITlsServer(const ITlsServer&) = delete;
    ITlsServer& operator=(const ITlsServer&) = delete;

    /// @brief Open the listener on the given local endpoint.
    virtual infra::Result<Endpoint> open(const Endpoint& local_endpoint) = 0;

    /// @brief Accept one connection. Handler is invoked with either a
    ///        ready byte stream or an Error.
    virtual void async_accept(std::stop_token cancellation_token, AcceptHandler handler) = 0;

    /// @brief Stop accepting. Idempotent.
    virtual void close() noexcept = 0;
};

} // namespace transport

#endif

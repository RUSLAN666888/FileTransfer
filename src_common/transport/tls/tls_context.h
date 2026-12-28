#ifndef TRANSPORT_TLS_TLS_CONTEXT_H
#define TRANSPORT_TLS_TLS_CONTEXT_H

#include <memory>
#include <string>

#include <asio/ssl/context.hpp>

#include "infra/result.h"

namespace transport
{

/// Owns an OpenSSL-backed Asio TLS context.
/// TLS is restricted to TLS 1.3. Client contexts deliberately do not use
/// CA validation: trust is established by the application's SPKI pin check.
class TlsContext final
{
  public:
    using Ptr = std::shared_ptr<TlsContext>;

    static infra::Result<Ptr> create_client();

    /// Loads an existing PEM certificate chain and PEM private key.
    static infra::Result<Ptr> create_server(const std::string& certificate_chain_file, const std::string& private_key_file);

    /// Creates a self-signed P-256 certificate and private key if neither
    /// output file exists. Existing files are never overwritten.
    static infra::Result<void> generate_self_signed_certificate(const std::string& certificate_file, const std::string& private_key_file, const std::string& common_name,
                                                                int validity_days = 3650);

    asio::ssl::context& native() noexcept { return context_; }
    const asio::ssl::context& native() const noexcept { return context_; }

  private:
    explicit TlsContext(asio::ssl::context::method method);

    infra::Result<void> configure_tls13();

    asio::ssl::context context_;
};

} // namespace transport

#endif

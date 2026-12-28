#include "transport/tls/tls_transport.h"

#include <asio/dispatch.hpp>
#include <asio/error.hpp>
#include <asio/post.hpp>
#include <asio/ssl/error.hpp>

#include <functional>
#include <memory>
#include <string>

#include <openssl/evp.h>
#include <openssl/x509.h>

namespace transport
{

TlsTransport::TlsTransport(std::shared_ptr<TlsContext> context, asio::ssl::stream<asio::ip::tcp::socket>&& stream)
    : context_(std::move(context)), stream_(std::move(stream)), peer_spki_sha256_(calculate_peer_spki(stream_.native_handle()))
{
}

TlsTransport::~TlsTransport() { close(); }

std::optional<TlsTransport::SpkiFingerprint> TlsTransport::calculate_peer_spki(SSL* ssl) noexcept
{
    if (!ssl)
        return std::nullopt;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    X509* cert = SSL_get1_peer_certificate(ssl);
#else
    X509* cert = SSL_get_peer_certificate(ssl);
#endif
    if (!cert)
        return std::nullopt;

    EVP_PKEY* key = X509_get_pubkey(cert);
    X509_free(cert);
    if (!key)
        return std::nullopt;

    const int der_size = i2d_PUBKEY(key, nullptr);
    if (der_size <= 0)
    {
        EVP_PKEY_free(key);
        return std::nullopt;
    }

    std::vector<unsigned char> der(static_cast<std::size_t>(der_size));
    unsigned char* cursor = der.data();
    const int written = i2d_PUBKEY(key, &cursor);
    EVP_PKEY_free(key);

    if (written != der_size)
        return std::nullopt;

    SpkiFingerprint fingerprint{};
    unsigned int digest_size = 0;
    if (EVP_Digest(der.data(), der.size(), fingerprint.data(), &digest_size, EVP_sha256(), nullptr) != 1 || digest_size != fingerprint.size())
    {
        return std::nullopt;
    }

    return fingerprint;
}

void TlsTransport::async_read_some(std::span<std::uint8_t> buffer, std::stop_token cancellation_token, ReadHandler handler)
{
    auto ex = stream_.get_executor();
    asio::dispatch(ex,
                   [this, buffer, cancellation_token, handler = std::move(handler)]() mutable
                   {
                       if (!handler)
                           return;

                       if (close_requested_.load())
                       {
                           handler(infra::Error{"TLS transport is closed"});
                           return;
                       }
                       if (read_pending_)
                       {
                           handler(infra::Error{"A TLS read operation is already pending"});
                           return;
                       }
                       if (buffer.empty())
                       {
                           handler(ReadResult{});
                           return;
                       }
                       if (cancellation_token.stop_requested())
                       {
                           handler(infra::Error{"TLS read operation cancelled"});
                           return;
                       }

                       read_pending_ = true;
                       auto cancellation = std::make_shared<std::stop_callback<std::function<void()>>>(cancellation_token, [this] { close(); });

                       stream_.async_read_some(asio::buffer(buffer.data(), buffer.size()),
                                               [this, handler = std::move(handler), cancellation](const asio::error_code& ec, std::size_t n) mutable
                                               {
                                                   read_pending_ = false;
                                                   if (ec == asio::error::eof || ec == asio::ssl::error::stream_truncated)
                                                   {
                                                       if (ec == asio::error::eof)
                                                       {
                                                           handler(ReadResult{n, true});
                                                       }
                                                       else
                                                       {
                                                           handler(infra::Error{"TLS stream ended without close_notify"});
                                                       }
                                                       return;
                                                   }
                                                   if (ec)
                                                   {
                                                       handler(infra::Error{ec.message()});
                                                       return;
                                                   }
                                                   handler(ReadResult{n, false});
                                               });
                   });
}

void TlsTransport::async_write_some(std::span<const std::uint8_t> buffer, std::stop_token cancellation_token, WriteHandler handler)
{
    auto ex = stream_.get_executor();
    asio::dispatch(ex,
                   [this, buffer, cancellation_token, handler = std::move(handler)]() mutable
                   {
                       if (!handler)
                           return;

                       if (close_requested_.load())
                       {
                           handler(infra::Error{"TLS transport is closed"});
                           return;
                       }
                       if (write_pending_)
                       {
                           handler(infra::Error{"A TLS write operation is already pending"});
                           return;
                       }
                       if (buffer.empty())
                       {
                           handler(std::size_t{0});
                           return;
                       }
                       if (cancellation_token.stop_requested())
                       {
                           handler(infra::Error{"TLS write operation cancelled"});
                           return;
                       }

                       write_pending_ = true;
                       auto cancellation = std::make_shared<std::stop_callback<std::function<void()>>>(cancellation_token, [this] { close(); });

                       stream_.async_write_some(asio::buffer(buffer.data(), buffer.size()),
                                                [this, handler = std::move(handler), cancellation](const asio::error_code& ec, std::size_t n) mutable
                                                {
                                                    write_pending_ = false;
                                                    if (ec)
                                                    {
                                                        handler(infra::Error{ec.message()});
                                                        return;
                                                    }
                                                    handler(n);
                                                });
                   });
}

void TlsTransport::close() noexcept
{
    if (close_requested_.exchange(true))
        return;

    asio::dispatch(stream_.get_executor(),
                   [this]
                   {
                       asio::error_code ignored;
                       stream_.lowest_layer().cancel(ignored);
                       stream_.lowest_layer().shutdown(asio::ip::tcp::socket::shutdown_both, ignored);
                       stream_.lowest_layer().close(ignored);
                   });
}

} // namespace transport

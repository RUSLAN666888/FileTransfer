#ifndef TRANSPORT_TLS_TLS_TRANSPORT_H
#define TRANSPORT_TLS_TLS_TRANSPORT_H

#include <asio/ip/tcp.hpp>
#include <asio/ssl/stream.hpp>

#include <array>
#include <atomic>
#include <memory>
#include <optional>

#include "transport/i_transport.h"
#include "transport/tls/tls_context.h"

namespace transport
{

/// ITransport implemented by an established TLS 1.3 stream.
/// The owner must keep this object alive until all initiated handlers complete.
/// Read/write buffers must remain valid until their corresponding handlers run.
class TlsTransport final : public ITransport
{
  public:
    using SpkiFingerprint = std::array<std::uint8_t, 32>;

    ~TlsTransport() override;

    TlsTransport(const TlsTransport&) = delete;
    TlsTransport& operator=(const TlsTransport&) = delete;
    TlsTransport(TlsTransport&&) = delete;
    TlsTransport& operator=(TlsTransport&&) = delete;

    void async_read_some(std::span<std::uint8_t> buffer, std::stop_token cancellation_token, ReadHandler handler) override;

    void async_write_some(std::span<const std::uint8_t> buffer, std::stop_token cancellation_token, WriteHandler handler) override;

    void close() noexcept override;

    /// SHA-256 over DER-encoded SubjectPublicKeyInfo of the peer certificate.
    /// Empty when the peer did not present a certificate (normal for the
    /// server side unless client-certificate authentication is enabled).
    [[nodiscard]] std::optional<SpkiFingerprint> peer_spki_sha256() const noexcept { return peer_spki_sha256_; }

  private:
    friend class TlsConnector;
    friend class TlsListener;

    TlsTransport(std::shared_ptr<TlsContext> context, asio::ssl::stream<asio::ip::tcp::socket>&& stream);

    static std::optional<SpkiFingerprint> calculate_peer_spki(SSL* ssl) noexcept;

    std::shared_ptr<TlsContext> context_; // Must outlive stream_.
    asio::ssl::stream<asio::ip::tcp::socket> stream_;
    std::atomic_bool close_requested_{false};
    bool read_pending_ = false;  // Accessed only on stream executor.
    bool write_pending_ = false; // Accessed only on stream executor.
    std::optional<SpkiFingerprint> peer_spki_sha256_;
};

} // namespace transport

#endif

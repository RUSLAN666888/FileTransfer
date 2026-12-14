#ifndef TRANSPORT_UDP_UDP_TRANSPORT_H
#define TRANSPORT_UDP_UDP_TRANSPORT_H

#include <memory>

#include <asio/io_context.hpp>

#include "infra/result.h"
#include "transport/udp/i_udp_transport.h"

namespace transport
{

class AsioUdpTransport final : public IUdpTransport
{
  public:
    explicit AsioUdpTransport(asio::io_context& io_context);
    ~AsioUdpTransport() override;

    AsioUdpTransport(const AsioUdpTransport&) = delete;
    AsioUdpTransport& operator=(const AsioUdpTransport&) = delete;

    infra::Result<void> bind(const Endpoint& local_endpoint) override;

    void async_send_to(std::span<const std::uint8_t> buffer, const Endpoint& remote_endpoint, std::stop_token cancellation_token, UdpSendHandler handler) override;

    void async_receive_from(std::span<std::uint8_t> buffer, std::stop_token cancellation_token, UdpReceiveHandler handler) override;

    void close() noexcept override;

    [[nodiscard]]
    infra::Result<Endpoint> local_endpoint() const;

  private:
    struct State;

    std::shared_ptr<State> state_;
};

} // namespace transport

#endif

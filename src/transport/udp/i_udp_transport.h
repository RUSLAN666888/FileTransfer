
#ifndef TRANSPORT_I_UDP_TRANSPORT_H
#define TRANSPORT_I_UDP_TRANSPORT_H

#include <cstdint>
#include <functional>
#include <span>
#include <stop_token>

#include "infra/result.h"
#include "transport/endpoint.h"

namespace transport
{

struct UdpReceiveResult
{
    std::size_t bytes_transferred = 0;
    Endpoint remote_endpoint;
};

using UdpSendHandler = std::function<void(infra::Result<std::size_t>)>;
using UdpReceiveHandler = std::function<void(infra::Result<UdpReceiveResult>)>;

class IUdpTransport
{
  public:
    virtual ~IUdpTransport() = default;

    // Sends one UDP datagram to the specified remote endpoint.
    // The operation either sends the complete datagram or completes with an error.
    // The caller must keep the buffer valid until the handler is invoked.
    // Cancellation is controlled through stop_token.
    virtual void async_send_to(std::span<const std::uint8_t> buffer, const Endpoint& remote_endpoint, std::stop_token cancellation_token, UdpSendHandler handler) = 0;

    // Receives one UDP datagram and reports the sender's endpoint.
    // The operation completes when a datagram is received, an error occurs if
    // the operation is cancelled, or the transport is closed.
    // The caller must keep the buffer valid until the handler is invoked.
    // If the datagram does not fit into the buffer, the result must report
    // the corresponding receive error rather than silently accepting truncation.
    // Cancellation is controlled through stop_token.
    virtual void async_receive_from(std::span<std::uint8_t> buffer, std::stop_token cancellation_token, UdpReceiveHandler handler) = 0;

    // Binds the UDP socket to a local endpoint.
    virtual infra::Result<void> bind(const Endpoint& local_endpoint) = 0;

    // Closes the transport and completes all pending operations.
    virtual void close() noexcept = 0;
};

} // namespace transport

#endif

#ifndef APP_CONNECTION_MANAGER_H
#define APP_CONNECTION_MANAGER_H

#include <asio/io_context.hpp>
#include <asio/steady_timer.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <unordered_map>
#include <vector>

#include "app/event_bus.h"
#include "app/events.h"
#include "domain/fsm/connection_fsm.h"
#include "protocol/relay_frame_codec.h"
#include "transport/i_transport.h"
#include "transport/tls/i_tls_server.h"

namespace app
{

/// @brief Owns accepted TLS connections and their lifecycle.
///
/// Responsibilities:
///   - accept loop via ITlsServer;
///   - per-connection accumulator + RelayFrameCodec::decode + dispatch;
///   - ConnectionFsm::handle for lifecycle events;
///   - execute ConnectionFsm effects (send frames, close, publish);
///   - handshake / register timeouts;
///   - fail_connection: single idempotent entry point for all failures.
///
/// Does NOT:
///   - verify REGISTER (PeerRegistry does);
///   - decide rendezvous or relay policy (other managers do);
///   - own peer identity (PeerRegistry does).
class ConnectionManager
{
  public:
    ConnectionManager(EventBus& bus, transport::ITlsServer& server, asio::io_context& io);

    ConnectionManager(const ConnectionManager&) = delete;
    ConnectionManager& operator=(const ConnectionManager&) = delete;

    /// @brief Start the accept loop. Idempotent.
    void start();

    /// @brief Stop accepting and close all connections. Idempotent.
    void shutdown();

    // --- EventBus handlers ---

    void on_register_valid(const RegisterValid& e);
    void on_register_invalid(const RegisterInvalid& e);
    void on_send_frame(const SendFrame& e);
    void on_fatal_error(const FatalError& e);
    void on_peer_dead(const PeerDead& e);
    void on_shutdown(const Shutdown& e);

  private:
    using Clock = std::chrono::steady_clock;

    struct Connection
    {
        std::unique_ptr<transport::ITransport> stream;
        domain::ConnectionState fsm_state = domain::ConnectionState::TlsHandshaking;
        std::vector<std::uint8_t> accumulator;

        asio::steady_timer handshake_timer;
        asio::steady_timer register_timer;

        bool closing = false;

        explicit Connection(asio::io_context& io) : handshake_timer(io), register_timer(io) {}
    };

    // --- accept loop ---

    void start_accept();
    void on_accept(infra::Result<std::unique_ptr<transport::ITransport>> result);

    // --- read loop ---

    void start_read(ConnectionId conn_id);
    void on_read(ConnectionId conn_id, std::shared_ptr<std::vector<std::uint8_t>> buffer, infra::Result<transport::ReadResult> result);

    // --- frame dispatch ---

    void dispatch(ConnectionId conn_id, const protocol::RelayFrameCodec::Frame& frame);
    void publish_register_verify(ConnectionId conn_id, const std::vector<std::uint8_t>& payload);

    // --- FSM + effects ---

    void handle_event(ConnectionId conn_id, const domain::ConnectionEvent& ev);
    void execute_effects(ConnectionId conn_id, const std::vector<domain::ConnectionEffect>& effects);
    void send_frame(ConnectionId conn_id, protocol::RelayFrameCodec::Frame frame);
    void send_error(ConnectionId conn_id, domain::RelayErrorCode code);
    void close_transport(ConnectionId conn_id);

    // --- failure path ---

    void fail_connection(ConnectionId conn_id, domain::RelayErrorCode error);
    void finish_close(ConnectionId conn_id);

    // --- timers ---

    void start_handshake_timer(ConnectionId conn_id);
    void cancel_handshake_timer(ConnectionId conn_id);
    void start_register_timer(ConnectionId conn_id);
    void cancel_register_timer(ConnectionId conn_id);

    EventBus& bus_;
    transport::ITlsServer& server_;
    asio::io_context& io_;

    ConnectionId next_id_ = 1;
    std::unordered_map<ConnectionId, Connection> connections_;

    bool accepting_ = false;
    bool shutting_down_ = false;
};

} // namespace app

#endif

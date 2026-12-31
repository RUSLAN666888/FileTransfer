#include "app/connection_manager.h"

#include <utility>

#include "protocol/relay_payloads.h"

namespace app
{

namespace
{

std::uint16_t to_wire_error(domain::RelayErrorCode c) { return static_cast<std::uint16_t>(c); }

std::size_t read_u32_be(const std::vector<std::uint8_t>& b, std::size_t off)
{
    return (static_cast<std::size_t>(b[off]) << 24) | (static_cast<std::size_t>(b[off + 1]) << 16) | (static_cast<std::size_t>(b[off + 2]) << 8) |
           static_cast<std::size_t>(b[off + 3]);
}

} // namespace

ConnectionManager::ConnectionManager(EventBus& bus, transport::ITlsServer& server, asio::io_context& io) : bus_(bus), server_(server), io_(io) {}

// --- accept loop -----------------------------------------------------------

void ConnectionManager::start()
{
    if (accepting_ || shutting_down_)
        return;
    accepting_ = true;
    start_accept();
}

void ConnectionManager::shutdown()
{
    if (shutting_down_)
        return;
    shutting_down_ = true;
    accepting_ = false;

    server_.close();

    std::vector<ConnectionId> ids;
    ids.reserve(connections_.size());
    for (auto& [id, conn] : connections_)
    {
        ids.push_back(id);
    }
    for (ConnectionId id : ids)
    {
        fail_connection(id, domain::RelayErrorCode::ServerShutdown);
    }
}

void ConnectionManager::start_accept()
{
    if (shutting_down_)
        return;
    server_.async_accept(std::stop_token{}, [this](infra::Result<std::unique_ptr<transport::ITransport>> result) { on_accept(std::move(result)); });
}

void ConnectionManager::on_accept(infra::Result<std::unique_ptr<transport::ITransport>> result)
{
    if (!result.has_value())
    {
        if (!shutting_down_)
            start_accept();
        return;
    }

    const ConnectionId id = next_id_++;

    auto [it, inserted] = connections_.try_emplace(id, io_);
    it->second.stream = std::move(result.value());

    // ITlsServer returns a ready byte stream: the TLS handshake is already
    // completed inside TlsListener. Feed TlsHandshakeOk to the FSM.
    handle_event(id, domain::ConnectionEvent{domain::ConnectionEventType::TlsHandshakeOk});

    if (!connections_.contains(id))
        return;

    start_register_timer(id);
    start_read(id);
    start_accept();
}

// --- read loop -------------------------------------------------------------

void ConnectionManager::start_read(ConnectionId conn_id)
{
    auto it = connections_.find(conn_id);
    if (it == connections_.end())
        return;
    if (it->second.closing)
        return;
    if (!it->second.stream)
        return;

    auto buffer = std::make_shared<std::vector<std::uint8_t>>(65536);
    auto& stream = it->second.stream;

    stream->async_read_some(std::span<std::uint8_t>(buffer->data(), buffer->size()), std::stop_token{},
                            [this, conn_id, buffer](infra::Result<transport::ReadResult> result) { on_read(conn_id, buffer, result); });
}

void ConnectionManager::on_read(ConnectionId conn_id, std::shared_ptr<std::vector<std::uint8_t>> buffer, infra::Result<transport::ReadResult> result)
{
    auto it = connections_.find(conn_id);
    if (it == connections_.end())
        return;
    if (it->second.closing)
        return;

    if (!result.has_value())
    {
        fail_connection(conn_id, domain::RelayErrorCode::None);
        return;
    }

    const transport::ReadResult r = result.value();

    if (r.eof)
    {
        fail_connection(conn_id, domain::RelayErrorCode::None);
        return;
    }

    if (r.bytes_transferred == 0)
    {
        start_read(conn_id);
        return;
    }

    it->second.accumulator.insert(it->second.accumulator.end(), buffer->begin(), buffer->begin() + static_cast<std::ptrdiff_t>(r.bytes_transferred));

    while (true)
    {
        auto& acc = it->second.accumulator;
        if (acc.size() < protocol::RelayFrameCodec::kHeaderSize)
            break;

        const std::size_t len = read_u32_be(acc, 2);

        // Guard against a huge declared length before waiting for payload.
        if (len > protocol::RelayFrameCodec::kMaxDataPayload)
        {
            fail_connection(conn_id, domain::RelayErrorCode::ProtocolViolation);
            return;
        }

        if (acc.size() < protocol::RelayFrameCodec::kHeaderSize + len)
            break;

        std::vector<std::uint8_t> one(acc.begin(), acc.begin() + static_cast<std::ptrdiff_t>(protocol::RelayFrameCodec::kHeaderSize + len));
        acc.erase(acc.begin(), acc.begin() + static_cast<std::ptrdiff_t>(protocol::RelayFrameCodec::kHeaderSize + len));

        auto decoded = protocol::RelayFrameCodec::decode(one);
        if (!decoded.has_value())
        {
            fail_connection(conn_id, domain::RelayErrorCode::ProtocolViolation);
            return;
        }

        dispatch(conn_id, decoded.value());

        if (!connections_.contains(conn_id))
            return;
        if (connections_.at(conn_id).closing)
            return;
    }

    start_read(conn_id);
}

// --- dispatch --------------------------------------------------------------

void ConnectionManager::dispatch(ConnectionId conn_id, const protocol::RelayFrameCodec::Frame& frame)
{
    auto it = connections_.find(conn_id);
    if (it == connections_.end())
        return;

    // 1. Lifecycle event to the FSM.
    domain::ConnectionEvent ev{};
    ev.type = domain::ConnectionEventType::FrameReceived;
    ev.frame_type = frame.type;
    handle_event(conn_id, ev);

    if (!connections_.contains(conn_id))
        return;
    if (connections_.at(conn_id).closing)
        return;

    // 2. REGISTER in TlsReady: parse and publish verification request.
    if (frame.type == domain::RelayMessageType::Register)
    {
        publish_register_verify(conn_id, frame.payload);
        return;
    }

    // 3. Everything else is only valid in Registered.
    const auto& conn = connections_.at(conn_id);
    if (conn.fsm_state != domain::ConnectionState::Registered)
        return;

    switch (frame.type)
    {
    case domain::RelayMessageType::RelayPong:
        bus_.publish(PongReceived{conn_id});
        return;

    case domain::RelayMessageType::RendezvousRequest:
    {
        auto p = protocol::decode_rendezvous_request(frame.payload);
        if (!p)
        {
            fail_connection(conn_id, domain::RelayErrorCode::ProtocolViolation);
            return;
        }
        bus_.publish(RendezvousRequestReceived{conn_id, p->target_peer_id, p->session_nonce});
        return;
    }

    case domain::RelayMessageType::RendezvousAccept:
    {
        auto p = protocol::decode_rendezvous_accept(frame.payload);
        if (!p)
        {
            fail_connection(conn_id, domain::RelayErrorCode::ProtocolViolation);
            return;
        }
        bus_.publish(RendezvousAcceptReceived{conn_id, p->session_nonce});
        return;
    }

    case domain::RelayMessageType::RendezvousReject:
    {
        auto p = protocol::decode_rendezvous_reject(frame.payload);
        if (!p)
        {
            fail_connection(conn_id, domain::RelayErrorCode::ProtocolViolation);
            return;
        }
        bus_.publish(RendezvousRejectReceived{conn_id, p->session_nonce, static_cast<domain::RelayErrorCode>(p->reason)});
        return;
    }

    case domain::RelayMessageType::RendezvousCancel:
    {
        auto p = protocol::decode_rendezvous_cancel(frame.payload);
        if (!p)
        {
            fail_connection(conn_id, domain::RelayErrorCode::ProtocolViolation);
            return;
        }
        bus_.publish(RendezvousCancelReceived{conn_id, p->session_nonce});
        return;
    }

    case domain::RelayMessageType::PipeData:
    {
        auto p = protocol::decode_pipe_data(frame.payload);
        if (!p)
        {
            fail_connection(conn_id, domain::RelayErrorCode::ProtocolViolation);
            return;
        }
        bus_.publish(RelayDataReceived{conn_id, p->pipe_id, std::move(p->data)});
        return;
    }

    default:
        // Server-to-client types (RegisterOk, Error, RelayPing,
        // RendezvousMatch, PipeOpen, PipeClose) must not arrive from a client.
        fail_connection(conn_id, domain::RelayErrorCode::ProtocolViolation);
        return;
    }
}

void ConnectionManager::publish_register_verify(ConnectionId conn_id, const std::vector<std::uint8_t>& payload)
{
    auto p = protocol::decode_register(payload);
    if (!p)
    {
        fail_connection(conn_id, domain::RelayErrorCode::ProtocolViolation);
        return;
    }

    bus_.publish(RegisterVerifyRequest{conn_id, p->peer_id, p->pubkey, p->nonce, p->signature});
}

// --- FSM + effects ---------------------------------------------------------

void ConnectionManager::handle_event(ConnectionId conn_id, const domain::ConnectionEvent& ev)
{
    auto it = connections_.find(conn_id);
    if (it == connections_.end())
        return;
    if (it->second.closing)
        return;

    auto [new_state, effects] = domain::handle(it->second.fsm_state, ev);
    it->second.fsm_state = new_state;

    execute_effects(conn_id, effects);
}

void ConnectionManager::execute_effects(ConnectionId conn_id, const std::vector<domain::ConnectionEffect>& effects)
{
    for (const auto& eff : effects)
    {
        if (!connections_.contains(conn_id))
            return;

        switch (eff.type)
        {
        case domain::ConnectionEffectType::SendRegisterOk:
            send_frame(conn_id, protocol::RelayFrameCodec::Frame{domain::RelayMessageType::RegisterOk, protocol::encode_register_ok()});
            break;

        case domain::ConnectionEffectType::SendError:
            send_error(conn_id, eff.error);
            break;

        case domain::ConnectionEffectType::CloseTransport:
            close_transport(conn_id);
            break;

        case domain::ConnectionEffectType::PublishConnectionFailed:
            bus_.publish(ConnectionFailed{conn_id, eff.error});
            break;

        case domain::ConnectionEffectType::PublishRegisterVerify:
            // Handled in dispatch() before the Registered check.
            break;

        case domain::ConnectionEffectType::PublishPeerRegistered:
            // PeerRegistry publishes PeerRegistered on RegisterValid.
            break;
        }
    }
}

void ConnectionManager::send_frame(ConnectionId conn_id, protocol::RelayFrameCodec::Frame frame)
{
    auto it = connections_.find(conn_id);
    if (it == connections_.end())
        return;
    if (it->second.closing)
        return;
    if (!it->second.stream)
        return;

    auto encoded = protocol::RelayFrameCodec::encode(frame);
    if (!encoded.has_value())
    {
        fail_connection(conn_id, domain::RelayErrorCode::Internal);
        return;
    }

    auto bytes = std::make_shared<std::vector<std::uint8_t>>(std::move(encoded.value()));
    auto offset = std::make_shared<std::size_t>(0);

    auto write_loop = std::make_shared<std::function<void()>>();
    *write_loop = [this, conn_id, bytes, offset, write_loop]()
    {
        auto it2 = connections_.find(conn_id);
        if (it2 == connections_.end())
            return;
        if (it2->second.closing)
            return;
        if (!it2->second.stream)
            return;

        auto& stream = it2->second.stream;
        stream->async_write_some(std::span<const std::uint8_t>(bytes->data() + *offset, bytes->size() - *offset), std::stop_token{},
                                 [this, conn_id, bytes, offset, write_loop](infra::Result<std::size_t> result)
                                 {
                                     if (!result.has_value())
                                     {
                                         fail_connection(conn_id, domain::RelayErrorCode::None);
                                         return;
                                     }
                                     *offset += result.value();
                                     if (*offset < bytes->size())
                                     {
                                         (*write_loop)();
                                     }
                                 });
    };
    (*write_loop)();
}
void ConnectionManager::send_error(ConnectionId conn_id, domain::RelayErrorCode code)
{
    send_frame(conn_id, protocol::RelayFrameCodec::Frame{domain::RelayMessageType::Error, protocol::encode_error(to_wire_error(code), "")});
}

void ConnectionManager::close_transport(ConnectionId conn_id)
{
    auto it = connections_.find(conn_id);
    if (it == connections_.end())
        return;
    if (it->second.stream)
    {
        it->second.stream->close();
    }
}

// --- failure path ----------------------------------------------------------

void ConnectionManager::fail_connection(ConnectionId conn_id, domain::RelayErrorCode error)
{
    auto it = connections_.find(conn_id);
    if (it == connections_.end())
        return;
    if (it->second.closing)
        return;

    domain::ConnectionEvent ev{};
    if (error == domain::RelayErrorCode::None)
    {
        ev.type = domain::ConnectionEventType::Disconnect;
    }
    else if (error == domain::RelayErrorCode::ServerShutdown)
    {
        ev.type = domain::ConnectionEventType::Shutdown;
    }
    else
    {
        ev.type = domain::ConnectionEventType::FatalError;
        ev.error = error;
    }
    ev.error = error;

    // Call FSM directly (bypass handle_event's closing check, which is
    // about to be set).
    auto [new_state, effects] = domain::handle(it->second.fsm_state, ev);
    it->second.fsm_state = new_state;
    it->second.closing = true;

    cancel_handshake_timer(conn_id);
    cancel_register_timer(conn_id);

    execute_effects(conn_id, effects);

    close_transport(conn_id);
    finish_close(conn_id);
}

void ConnectionManager::finish_close(ConnectionId conn_id)
{
    auto it = connections_.find(conn_id);
    if (it == connections_.end())
        return;
    if (it->second.stream)
    {
        it->second.stream->close();
    }
    connections_.erase(it);
}

// --- EventBus handlers -----------------------------------------------------

void ConnectionManager::on_register_valid(const RegisterValid& e)
{
    cancel_register_timer(e.conn_id);
    handle_event(e.conn_id, domain::ConnectionEvent{domain::ConnectionEventType::RegisterValid});
}

void ConnectionManager::on_register_invalid(const RegisterInvalid& e)
{
    domain::ConnectionEvent ev{};
    ev.type = domain::ConnectionEventType::RegisterInvalid;
    ev.error = e.error;
    handle_event(e.conn_id, ev);
}

void ConnectionManager::on_send_frame(const SendFrame& e) { send_frame(e.conn_id, protocol::RelayFrameCodec::Frame{e.type, e.payload}); }

void ConnectionManager::on_fatal_error(const FatalError& e) { fail_connection(e.conn_id, e.error); }

void ConnectionManager::on_peer_dead(const PeerDead& e) { fail_connection(e.conn_id, domain::RelayErrorCode::None); }

void ConnectionManager::on_shutdown(const Shutdown&) { shutdown(); }

// --- timers ----------------------------------------------------------------

void ConnectionManager::start_handshake_timer(ConnectionId conn_id)
{
    auto it = connections_.find(conn_id);
    if (it == connections_.end())
        return;

    it->second.handshake_timer.expires_after(std::chrono::seconds(10));
    it->second.handshake_timer.async_wait(
        [this, conn_id](const asio::error_code& ec)
        {
            if (ec)
                return;
            fail_connection(conn_id, domain::RelayErrorCode::None);
        });
}

void ConnectionManager::cancel_handshake_timer(ConnectionId conn_id)
{
    auto it = connections_.find(conn_id);
    if (it == connections_.end())
        return;
    it->second.handshake_timer.cancel();
}

void ConnectionManager::start_register_timer(ConnectionId conn_id)
{
    auto it = connections_.find(conn_id);
    if (it == connections_.end())
        return;

    it->second.register_timer.expires_after(std::chrono::seconds(10));
    it->second.register_timer.async_wait(
        [this, conn_id](const asio::error_code& ec)
        {
            if (ec)
                return;
            fail_connection(conn_id, domain::RelayErrorCode::ProtocolViolation);
        });
}

void ConnectionManager::cancel_register_timer(ConnectionId conn_id)
{
    auto it = connections_.find(conn_id);
    if (it == connections_.end())
        return;
    it->second.register_timer.cancel();
}

} // namespace app

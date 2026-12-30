#include "app/peer_registry.h"

#include <vector>

namespace app
{

namespace
{

std::vector<std::uint8_t> signed_input(const domain::PeerId& peer_id, const SessionNonce& nonce)
{
    std::vector<std::uint8_t> out;
    out.reserve(peer_id.raw().size() + nonce.size());
    out.insert(out.end(), peer_id.raw().begin(), peer_id.raw().end());
    out.insert(out.end(), nonce.begin(), nonce.end());
    return out;
}

} // namespace

PeerRegistry::PeerRegistry(EventBus& bus, infra::ICrypto& crypto) : bus_(bus), crypto_(crypto) {}

std::optional<ConnectionId> PeerRegistry::conn_for(const domain::PeerId& peer_id) const
{
    auto it = peer_to_conn_.find(peer_id);
    if (it == peer_to_conn_.end())
        return std::nullopt;
    return it->second;
}

std::optional<domain::PeerId> PeerRegistry::peer_id_for(ConnectionId conn_id) const
{
    auto it = conn_to_peer_.find(conn_id);
    if (it == conn_to_peer_.end())
        return std::nullopt;
    return it->second;
}

bool PeerRegistry::is_registered(const domain::PeerId& peer_id) const { return peer_to_conn_.contains(peer_id); }

bool PeerRegistry::is_registered(ConnectionId conn_id) const { return conn_to_peer_.contains(conn_id); }

void PeerRegistry::on_register_verify_request(const RegisterVerifyRequest& e)
{
    // 1. PeerId must match SHA-256(pubkey) truncated to 128 bits.
    std::array<std::uint8_t, 32> digest{};
    crypto_.sha256(digest.data(), e.pubkey.data(), e.pubkey.size());
    const domain::PeerId derived = domain::PeerId::from_sha256_truncated(digest);
    if (derived != e.peer_id)
    {
        bus_.publish(RegisterInvalid{e.conn_id, domain::ConnectionErrorCode::ProtocolViolation});
        return;
    }

    // 2. Ed25519 signature over peer_id || nonce must verify against pubkey.
    const auto msg = signed_input(e.peer_id, e.nonce);
    const bool sig_ok = crypto_.ed25519Verify(e.signature.data(), msg.data(), msg.size(), e.pubkey.data());
    if (!sig_ok)
    {
        bus_.publish(RegisterInvalid{e.conn_id, domain::ConnectionErrorCode::ProtocolViolation});
        return;
    }

    // 3. One active registration per PeerId.
    if (peer_to_conn_.contains(e.peer_id))
    {
        bus_.publish(RegisterInvalid{e.conn_id, domain::ConnectionErrorCode::AlreadyRegistered});
        return;
    }

    // 4. Bind and announce.
    peer_to_conn_.emplace(e.peer_id, e.conn_id);
    conn_to_peer_.emplace(e.conn_id, e.peer_id);

    bus_.publish(RegisterValid{e.conn_id, e.peer_id});
    bus_.publish(PeerRegistered{e.peer_id, e.conn_id});
}

void PeerRegistry::on_connection_failed(const ConnectionFailed& e) { unregister_connection(e.conn_id); }

void PeerRegistry::on_peer_dead(const PeerDead& e) { unregister_connection(e.conn_id); }

void PeerRegistry::unregister_connection(ConnectionId conn_id)
{
    auto it = conn_to_peer_.find(conn_id);
    if (it == conn_to_peer_.end())
    {
        // Idempotent: ConnectionFailed and PeerDead may both arrive for the
        // same connection, and the connection may have failed before
        // REGISTER ever succeeded.
        return;
    }

    const domain::PeerId peer_id = it->second;
    conn_to_peer_.erase(it);
    peer_to_conn_.erase(peer_id);

    bus_.publish(PeerUnregistered{peer_id});
}

} // namespace app

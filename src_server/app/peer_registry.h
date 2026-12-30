#ifndef APP_PEER_REGISTRY_H
#define APP_PEER_REGISTRY_H

#include <map>
#include <optional>

#include "app/event_bus.h"
#include "app/events.h"
#include "domain/value/peer_id.h"
#include "infra/crypto/i_crypto.h"

namespace app
{

/// @brief Registry of active peer registrations on the relay server.
///
/// Owns two maps: PeerId -> ConnectionId and ConnectionId -> PeerId.
/// Enforces the invariant "one active registration per PeerId".
///
///
/// Subscribes to:
///   - RegisterVerifyRequest
///   - ConnectionFailed
///   - PeerDead (if present)
///
/// Publishes:
///   - RegisterValid
///   - RegisterInvalid
///   - PeerRegistered
///   - PeerUnregistered
///
/// TODO(v1.x): nonce replay window. A PeerId may replay the same nonce
/// within a configurable window (default 5 minutes). Currently not
/// checked; add a bounded map of accepted nonces with timestamps.
class PeerRegistry
{
  public:
    PeerRegistry(EventBus& bus, infra::ICrypto& crypto);

    PeerRegistry(const PeerRegistry&) = delete;
    PeerRegistry& operator=(const PeerRegistry&) = delete;

    // --- lookups (used by other managers) ---

    std::optional<ConnectionId> conn_for(const domain::PeerId& peer_id) const;
    std::optional<domain::PeerId> peer_id_for(ConnectionId conn_id) const;

    bool is_registered(const domain::PeerId& peer_id) const;
    bool is_registered(ConnectionId conn_id) const;

    // --- EventBus handlers ---

    void on_register_verify_request(const RegisterVerifyRequest& e);
    void on_connection_failed(const ConnectionFailed& e);
    void on_peer_dead(const PeerDead& e);

  private:
    void unregister_connection(ConnectionId conn_id);

    EventBus& bus_;
    infra::ICrypto& crypto_;

    std::map<domain::PeerId, ConnectionId> peer_to_conn_;
    std::map<ConnectionId, domain::PeerId> conn_to_peer_;
};

} // namespace app

#endif

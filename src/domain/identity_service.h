#ifndef DOMAIN_IDENTITY_SERVICE_H
#define DOMAIN_IDENTITY_SERVICE_H

#include "domain/value/peer_id.h"
#include "infra/keystore/i_keystore.h"
#include "infra/result.h"

namespace infra
{
class ICrypto;
class IKeystore;
} // namespace infra

namespace domain
{

/// @brief Local identity: the PeerId plus the two keypairs it depends on.
///
/// `peer_id` is derived from the Ed25519 public key and identifies the
/// peer on the network. `ed25519` signs discovery packets and REGISTER.
/// `x25519` is the Noise XX static key; it is independent from the
/// identity by design.
struct Identity
{
    PeerId peer_id;
    infra::Keypair ed25519;
    infra::X25519Keypair x25519;
};

/// @brief Loads or creates the local keypairs and derives the PeerId.
///
/// Wraps `IKeystore` (persistence) and `ICrypto` (SHA-256) into one
/// "two keypairs -> Identity" operation. The first call generates and
/// stores both keypairs; subsequent calls return the same Identity.
class IdentityService
{
  public:
    IdentityService(infra::IKeystore& keystore, infra::ICrypto& crypto);

    /// @brief Load both keypairs or generate and persist new ones, then
    ///        derive the PeerId as `SHA-256(ed25519.public_key)` truncated
    ///        to 128 bits.
    ///
    /// Idempotent: the PeerId is stable across restarts, because the
    /// identity keypair is stable.
    infra::Result<Identity> load_or_create();

  private:
    infra::IKeystore& keystore_;
    infra::ICrypto& crypto_;
};

} // namespace domain

#endif

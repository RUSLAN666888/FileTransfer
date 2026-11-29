#ifndef INFRA_KEY_STORE_I_KEY_STORE_H
#define INFRA_KEY_STORE_I_KEY_STORE_H

#include "infra/crypto/keypair.h"
#include "infra/result.h"

namespace infra
{

/// @brief Persistent storage for the peer's two keypairs.
///
/// The two pairs have different roles and lifetimes:
///  - the Ed25519 identity is long-lived and defines the PeerId;
///  - the X25519 static key is used by Noise XX and is independent of
///    the identity (compromise of one must not compromise the other).
///
/// Implementations store them separately; the interface keeps them
/// apart so that a caller only loads what it needs.
class IKeystore
{
  public:
    virtual ~IKeystore() = default;

    /// @brief Load the Ed25519 identity keypair, or generate and persist
    ///        a new one. Idempotent: subsequent calls return the same pair.
    virtual Result<Keypair> load_or_create_identity() = 0;

    /// @brief Replace the stored Ed25519 identity keypair.
    ///        Used by "regenerate identity". Changing it changes the
    ///        PeerId; the caller is responsible for the user-visible warning.
    virtual Result<void> store_identity(const Keypair& kp) = 0;

    /// @brief Load the X25519 static keypair, or generate and persist a
    ///        new one. Idempotent: subsequent calls return the same pair.
    virtual Result<X25519Keypair> load_or_create_noise_static() = 0;

    /// @brief Replace the stored X25519 static keypair.
    virtual Result<void> store_noise_static(const X25519Keypair& kp) = 0;
};

} // namespace infra

#endif

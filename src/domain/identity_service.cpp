#include "domain/identity_service.h"

#include "infra/crypto/i_crypto.h"
#include "infra/keystore/i_keystore.h"

namespace domain
{

IdentityService::IdentityService(infra::IKeystore& keystore, infra::ICrypto& crypto) : keystore_(keystore), crypto_(crypto) {}

infra::Result<Identity> IdentityService::load_or_create()
{
    auto ed = keystore_.load_or_create_identity();
    if (!ed)
        return ed.error();

    auto x = keystore_.load_or_create_noise_static();
    if (!x)
        return x.error();

    std::array<std::uint8_t, infra::ICrypto::kSha256Bytes> hash{};
    crypto_.sha256(hash.data(), ed.value().public_key.data(), ed.value().public_key.size());

    const PeerId peer_id = PeerId::from_sha256_truncated(hash);

    return Identity{peer_id, ed.value(), x.value()};
}
} // namespace domain

#include "infra/keystore/file_keystore.h"

#include "infra/crypto/i_crypto.h"
#include "infra/file_system/i_file_system.h"

#include <algorithm>
#include <span>
#include <vector>

namespace infra
{

namespace
{

// Ed25519 identity file: 96 bytes = 32 public + 64 private.
constexpr std::size_t kIdentityFileSize = ICrypto::kEd25519PublicKeyBytes + ICrypto::kEd25519PrivateKeyBytes;

// X25519 static file: 64 bytes = 32 public + 32 private.
constexpr std::size_t kNoiseFileSize = ICrypto::kX25519Bytes + ICrypto::kX25519Bytes;

std::vector<std::uint8_t> serialize_identity(const Keypair& kp)
{
    std::vector<std::uint8_t> out;
    out.reserve(kIdentityFileSize);
    out.insert(out.end(), kp.public_key.begin(), kp.public_key.end());
    out.insert(out.end(), kp.private_key.begin(), kp.private_key.end());
    return out;
}

Result<Keypair> deserialize_identity(std::span<const std::uint8_t> bytes)
{
    if (bytes.size() != kIdentityFileSize)
    {
        return Error{"identity key file has wrong size: " + std::to_string(bytes.size())};
    }
    Keypair kp{};
    std::copy(bytes.begin(), bytes.begin() + ICrypto::kEd25519PublicKeyBytes, kp.public_key.begin());
    std::copy(bytes.begin() + ICrypto::kEd25519PublicKeyBytes, bytes.end(), kp.private_key.begin());
    return kp;
}

std::vector<std::uint8_t> serialize_noise(const X25519Keypair& kp)
{
    std::vector<std::uint8_t> out;
    out.reserve(kNoiseFileSize);
    out.insert(out.end(), kp.public_key.begin(), kp.public_key.end());
    out.insert(out.end(), kp.private_key.begin(), kp.private_key.end());
    return out;
}

Result<X25519Keypair> deserialize_noise(std::span<const std::uint8_t> bytes)
{
    if (bytes.size() != kNoiseFileSize)
    {
        return Error{"noise key file has wrong size: " + std::to_string(bytes.size())};
    }
    X25519Keypair kp{};
    std::copy(bytes.begin(), bytes.begin() + ICrypto::kX25519Bytes, kp.public_key.begin());
    std::copy(bytes.begin() + ICrypto::kX25519Bytes, bytes.end(), kp.private_key.begin());
    return kp;
}

} // namespace

FileKeystore::FileKeystore(IFileSystem& fs, ICrypto& crypto, std::string identity_path, std::string noise_path)
    : fs_(fs), crypto_(crypto), identity_path_(std::move(identity_path)), noise_path_(std::move(noise_path))
{
}

Result<Keypair> FileKeystore::load_or_create_identity()
{
    if (!fs_.exists(identity_path_))
    {
        Keypair kp{};
        crypto_.ed25519Keypair(kp.public_key.data(), kp.private_key.data());
        auto r = store_identity(kp);
        if (!r)
            return r.error();
        return kp;
    }
    auto bytes = fs_.read_file(identity_path_);
    if (!bytes)
        return bytes.error();
    return deserialize_identity(bytes.value());
}

Result<void> FileKeystore::store_identity(const Keypair& kp) { return fs_.write_file_atomic(identity_path_, serialize_identity(kp)); }

Result<X25519Keypair> FileKeystore::load_or_create_noise_static()
{
    if (!fs_.exists(noise_path_))
    {
        X25519Keypair kp{};
        crypto_.x25519Keypair(kp.public_key.data(), kp.private_key.data());
        auto r = store_noise_static(kp);
        if (!r)
            return r.error();
        return kp;
    }
    auto bytes = fs_.read_file(noise_path_);
    if (!bytes)
        return bytes.error();
    return deserialize_noise(bytes.value());
}

Result<void> FileKeystore::store_noise_static(const X25519Keypair& kp) { return fs_.write_file_atomic(noise_path_, serialize_noise(kp)); }

} // namespace infra

#include "domain/identity_service.h"

#include "infra/crypto/sodium_crypto.h"
#include "infra/file_system/file_system.h"
#include "infra/keystore/file_keystore.h"

#include <gtest/gtest.h>

#include <filesystem>

namespace fs = std::filesystem;

namespace
{

using domain::IdentityService;
using domain::PeerId;
using infra::FileKeystore;
using infra::FileSystem;
using infra::SodiumCrypto;

class IdentityServiceTest : public ::testing::Test
{
  protected:
    FileSystem fs;
    SodiumCrypto crypto;
    fs::path dir;

    void SetUp() override
    {
        dir = fs::temp_directory_path() / ("ft_identity_" + std::to_string(std::rand()));
        fs::create_directories(dir);
    }

    void TearDown() override
    {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }

    std::string identity_path() const { return (dir / "key").string(); }
    std::string noise_path() const { return (dir / "noise_key").string(); }

    FileKeystore make_keystore() { return FileKeystore(fs, crypto, identity_path(), noise_path()); }
};

} // namespace

TEST_F(IdentityServiceTest, LoadOrCreateReturnsBothKeypairs)
{
    auto ks = make_keystore();
    IdentityService svc(ks, crypto);

    auto id = svc.load_or_create();
    ASSERT_TRUE(id) << id.error().message;

    // Both keypairs must be non-empty. A fresh X25519/Ed25519 keypair is
    // never all zeros, so checking for a non-zero first byte is enough.
    EXPECT_NE(id.value().ed25519.public_key[0], 0);
    EXPECT_NE(id.value().x25519.public_key[0], 0);

    EXPECT_TRUE(fs.exists(identity_path()));
    EXPECT_TRUE(fs.exists(noise_path()));
}

TEST_F(IdentityServiceTest, LoadOrCreateIsStableAcrossInstances)
{
    domain::Identity first;
    {
        auto ks = make_keystore();
        IdentityService svc(ks, crypto);

        auto id = svc.load_or_create();
        ASSERT_TRUE(id) << id.error().message;
        first = id.value();
    }

    {
        auto ks = make_keystore();
        IdentityService svc(ks, crypto);

        auto id = svc.load_or_create();
        ASSERT_TRUE(id) << id.error().message;
        EXPECT_EQ(id.value().peer_id, first.peer_id);
        EXPECT_EQ(id.value().ed25519, first.ed25519);
        EXPECT_EQ(id.value().x25519, first.x25519);
    }
}

TEST_F(IdentityServiceTest, LoadOrCreateIsIdempotent)
{
    auto ks = make_keystore();
    IdentityService svc(ks, crypto);

    auto a = svc.load_or_create();
    auto b = svc.load_or_create();
    ASSERT_TRUE(a);
    ASSERT_TRUE(b);

    EXPECT_EQ(a.value().peer_id, b.value().peer_id);
    EXPECT_EQ(a.value().ed25519, b.value().ed25519);
    EXPECT_EQ(a.value().x25519, b.value().x25519);
}

TEST_F(IdentityServiceTest, PeerIdMatchesSha256OfIdentityPublicKey)
{
    auto ks = make_keystore();
    IdentityService svc(ks, crypto);

    auto id = svc.load_or_create();
    ASSERT_TRUE(id);

    // Recompute the expected PeerId independently from the Ed25519 public key.
    std::array<std::uint8_t, 32> hash{};
    crypto.sha256(hash.data(), id.value().ed25519.public_key.data(), id.value().ed25519.public_key.size());

    const auto expected = PeerId::from_sha256_truncated(hash);
    EXPECT_EQ(id.value().peer_id, expected);
}

TEST_F(IdentityServiceTest, NoiseStaticIsIndependentOfIdentity)
{
    auto ks = make_keystore();
    IdentityService svc(ks, crypto);

    auto id = svc.load_or_create();
    ASSERT_TRUE(id);

    // Regenerating the identity must not change the Noise static key,
    // and vice versa. They are stored in separate files.
    infra::Keypair new_identity{};
    crypto.ed25519Keypair(new_identity.public_key.data(), new_identity.private_key.data());
    ASSERT_TRUE(ks.store_identity(new_identity));

    auto id2 = svc.load_or_create();
    ASSERT_TRUE(id2);

    EXPECT_NE(id2.value().peer_id, id.value().peer_id); // identity changed
    EXPECT_EQ(id2.value().x25519, id.value().x25519);   // noise static unchanged
}

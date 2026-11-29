#include "infra/keystore/file_keystore.h"

#include "infra/crypto/i_crypto.h"
#include "infra/crypto/keypair.h"
#include "infra/crypto/sodium_crypto.h"
#include "infra/file_system/file_system.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <vector>

namespace fs = std::filesystem;

namespace
{

using infra::FileKeystore;
using infra::FileSystem;
using infra::ICrypto;
using infra::Keypair;
using infra::SodiumCrypto;
using infra::X25519Keypair;

class FileKeystoreTest : public ::testing::Test
{
  protected:
    FileSystem fs;
    SodiumCrypto crypto;
    fs::path dir;

    void SetUp() override
    {
        dir = fs::temp_directory_path() / ("ft_keystore_" + std::to_string(std::rand()));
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

// ---- Identity (Ed25519) ----

TEST_F(FileKeystoreTest, LoadOrCreateIdentityGeneratesAndPersists)
{
    auto ks = make_keystore();

    auto kp = ks.load_or_create_identity();
    ASSERT_TRUE(kp) << kp.error().message;

    EXPECT_TRUE(fs.exists(identity_path()));

    // File size must be exactly public_key (32) + private_key (64) = 96.
    auto bytes = fs.read_file(identity_path());
    ASSERT_TRUE(bytes);
    EXPECT_EQ(bytes.value().size(), ICrypto::kEd25519PublicKeyBytes + ICrypto::kEd25519PrivateKeyBytes);
}

TEST_F(FileKeystoreTest, LoadOrCreateIdentityIsIdempotent)
{
    auto ks = make_keystore();

    auto kp1 = ks.load_or_create_identity();
    ASSERT_TRUE(kp1);

    auto kp2 = ks.load_or_create_identity();
    ASSERT_TRUE(kp2);

    EXPECT_EQ(kp1.value(), kp2.value());
}

TEST_F(FileKeystoreTest, ReloadIdentityFromNewInstanceReturnsSameKeypair)
{
    Keypair first;
    {
        auto ks = make_keystore();
        auto kp = ks.load_or_create_identity();
        ASSERT_TRUE(kp);
        first = kp.value();
    }

    {
        auto ks = make_keystore();
        auto kp = ks.load_or_create_identity();
        ASSERT_TRUE(kp);
        EXPECT_EQ(kp.value(), first);
    }
}

TEST_F(FileKeystoreTest, StoreIdentityReplacesExistingKeypair)
{
    auto ks = make_keystore();

    auto kp1 = ks.load_or_create_identity();
    ASSERT_TRUE(kp1);

    Keypair kp2{};
    crypto.ed25519Keypair(kp2.public_key.data(), kp2.private_key.data());

    ASSERT_TRUE(ks.store_identity(kp2)) << "store failed";

    auto kp3 = ks.load_or_create_identity();
    ASSERT_TRUE(kp3);
    EXPECT_EQ(kp3.value(), kp2);
    EXPECT_NE(kp3.value(), kp1.value());
}

TEST_F(FileKeystoreTest, StoreIdentityOnFreshPathCreatesFile)
{
    auto ks = make_keystore();

    Keypair kp{};
    crypto.ed25519Keypair(kp.public_key.data(), kp.private_key.data());

    ASSERT_TRUE(ks.store_identity(kp));

    auto loaded = ks.load_or_create_identity();
    ASSERT_TRUE(loaded);
    EXPECT_EQ(loaded.value(), kp);
}

TEST_F(FileKeystoreTest, CorruptedIdentityFileWithWrongSizeReturnsError)
{
    ASSERT_TRUE(fs.write_file_atomic(identity_path(), std::vector<std::uint8_t>(10, 0)));

    auto ks = make_keystore();
    auto kp = ks.load_or_create_identity();
    EXPECT_FALSE(kp);
    EXPECT_NE(kp.error().message.find("wrong size"), std::string::npos);
}

TEST_F(FileKeystoreTest, EmptyIdentityFileReturnsError)
{
    ASSERT_TRUE(fs.write_file_atomic(identity_path(), {}));

    auto ks = make_keystore();
    auto kp = ks.load_or_create_identity();
    EXPECT_FALSE(kp);
    EXPECT_NE(kp.error().message.find("wrong size"), std::string::npos);
}

TEST_F(FileKeystoreTest, IdentitySerializedFormatIsPublicThenPrivate)
{
    auto ks = make_keystore();

    auto kp = ks.load_or_create_identity();
    ASSERT_TRUE(kp);

    auto bytes = fs.read_file(identity_path());
    ASSERT_TRUE(bytes);
    ASSERT_EQ(bytes.value().size(), 96u);

    for (std::size_t i = 0; i < ICrypto::kEd25519PublicKeyBytes; ++i)
    {
        EXPECT_EQ(bytes.value()[i], kp.value().public_key[i]) << "i=" << i;
    }
    for (std::size_t i = 0; i < ICrypto::kEd25519PrivateKeyBytes; ++i)
    {
        EXPECT_EQ(bytes.value()[ICrypto::kEd25519PublicKeyBytes + i], kp.value().private_key[i]) << "i=" << i;
    }
}

// ---- Noise static (X25519) ----

TEST_F(FileKeystoreTest, LoadOrCreateNoiseStaticGeneratesAndPersists)
{
    auto ks = make_keystore();

    auto kp = ks.load_or_create_noise_static();
    ASSERT_TRUE(kp) << kp.error().message;

    EXPECT_TRUE(fs.exists(noise_path()));

    // File size must be exactly public_key (32) + private_key (32) = 64.
    auto bytes = fs.read_file(noise_path());
    ASSERT_TRUE(bytes);
    EXPECT_EQ(bytes.value().size(), ICrypto::kX25519Bytes + ICrypto::kX25519Bytes);
}

TEST_F(FileKeystoreTest, LoadOrCreateNoiseStaticIsIdempotent)
{
    auto ks = make_keystore();

    auto kp1 = ks.load_or_create_noise_static();
    ASSERT_TRUE(kp1);

    auto kp2 = ks.load_or_create_noise_static();
    ASSERT_TRUE(kp2);

    EXPECT_EQ(kp1.value(), kp2.value());
}

TEST_F(FileKeystoreTest, ReloadNoiseStaticFromNewInstanceReturnsSameKeypair)
{
    X25519Keypair first;
    {
        auto ks = make_keystore();
        auto kp = ks.load_or_create_noise_static();
        ASSERT_TRUE(kp);
        first = kp.value();
    }

    {
        auto ks = make_keystore();
        auto kp = ks.load_or_create_noise_static();
        ASSERT_TRUE(kp);
        EXPECT_EQ(kp.value(), first);
    }
}

TEST_F(FileKeystoreTest, StoreNoiseStaticReplacesExistingKeypair)
{
    auto ks = make_keystore();

    auto kp1 = ks.load_or_create_noise_static();
    ASSERT_TRUE(kp1);

    X25519Keypair kp2{};
    crypto.x25519Keypair(kp2.public_key.data(), kp2.private_key.data());

    ASSERT_TRUE(ks.store_noise_static(kp2)) << "store failed";

    auto kp3 = ks.load_or_create_noise_static();
    ASSERT_TRUE(kp3);
    EXPECT_EQ(kp3.value(), kp2);
    EXPECT_NE(kp3.value(), kp1.value());
}

TEST_F(FileKeystoreTest, StoreNoiseStaticOnFreshPathCreatesFile)
{
    auto ks = make_keystore();

    X25519Keypair kp{};
    crypto.x25519Keypair(kp.public_key.data(), kp.private_key.data());

    ASSERT_TRUE(ks.store_noise_static(kp));

    auto loaded = ks.load_or_create_noise_static();
    ASSERT_TRUE(loaded);
    EXPECT_EQ(loaded.value(), kp);
}

TEST_F(FileKeystoreTest, CorruptedNoiseFileWithWrongSizeReturnsError)
{
    ASSERT_TRUE(fs.write_file_atomic(noise_path(), std::vector<std::uint8_t>(10, 0)));

    auto ks = make_keystore();
    auto kp = ks.load_or_create_noise_static();
    EXPECT_FALSE(kp);
    EXPECT_NE(kp.error().message.find("wrong size"), std::string::npos);
}

TEST_F(FileKeystoreTest, EmptyNoiseFileReturnsError)
{
    ASSERT_TRUE(fs.write_file_atomic(noise_path(), {}));

    auto ks = make_keystore();
    auto kp = ks.load_or_create_noise_static();
    EXPECT_FALSE(kp);
    EXPECT_NE(kp.error().message.find("wrong size"), std::string::npos);
}

TEST_F(FileKeystoreTest, NoiseSerializedFormatIsPublicThenPrivate)
{
    auto ks = make_keystore();

    auto kp = ks.load_or_create_noise_static();
    ASSERT_TRUE(kp);

    auto bytes = fs.read_file(noise_path());
    ASSERT_TRUE(bytes);
    ASSERT_EQ(bytes.value().size(), 64u);

    for (std::size_t i = 0; i < ICrypto::kX25519Bytes; ++i)
    {
        EXPECT_EQ(bytes.value()[i], kp.value().public_key[i]) << "i=" << i;
    }
    for (std::size_t i = 0; i < ICrypto::kX25519Bytes; ++i)
    {
        EXPECT_EQ(bytes.value()[ICrypto::kX25519Bytes + i], kp.value().private_key[i]) << "i=" << i;
    }
}

// ---- Independence ----

TEST_F(FileKeystoreTest, IdentityAndNoiseFilesAreIndependent)
{
    auto ks = make_keystore();

    auto id = ks.load_or_create_identity();
    ASSERT_TRUE(id);

    auto noise = ks.load_or_create_noise_static();
    ASSERT_TRUE(noise);

    // Deleting the noise file must not affect the identity, and vice versa.
    std::error_code ec;
    fs::remove(noise_path(), ec);

    auto id_again = ks.load_or_create_identity();
    ASSERT_TRUE(id_again);
    EXPECT_EQ(id_again.value(), id.value());

    auto noise_again = ks.load_or_create_noise_static();
    ASSERT_TRUE(noise_again);
    EXPECT_NE(noise_again.value(), noise.value()); // regenerated, different pair
}

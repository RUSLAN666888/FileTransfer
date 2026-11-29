#include "infra/crypto/fake_random.h"
#include "infra/crypto/sodium_crypto.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

#include <gtest/gtest.h>

TEST(SodiumCrypto, Sha256KnownVector)
{
    // NIST FIPS 180-2: SHA-256("abc") = ba7816bf...15ad
    std::array<std::uint8_t, 3> input{'a', 'b', 'c'};
    std::array<std::uint8_t, 32> out{};

    infra::SodiumCrypto c;
    c.sha256(out.data(), input.data(), input.size());

    std::array<std::uint8_t, 32> expected{0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                                          0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    EXPECT_EQ(expected, out);
}

TEST(SodiumCrypto, Ed25519RoundTrip)
{
    infra::SodiumCrypto c;
    std::array<std::uint8_t, 32> pub{};
    std::array<std::uint8_t, 64> priv{};
    c.ed25519Keypair(pub.data(), priv.data());

    const std::array<std::uint8_t, 5> msg = {'h', 'e', 'l', 'l', 'o'};
    std::array<std::uint8_t, 64> sig{};
    c.ed25519Sign(sig.data(), msg.data(), msg.size(), priv.data());

    EXPECT_TRUE(c.ed25519Verify(sig.data(), msg.data(), msg.size(), pub.data()));

    // Tamper: flip a bit in the signature
    sig[0] ^= 0x01;
    EXPECT_FALSE(c.ed25519Verify(sig.data(), msg.data(), msg.size(), pub.data()));

    // Tamper: flip a bit in the message
    sig[0] ^= 0x01; // restore
    auto bad = msg;
    bad[0] ^= 0x01;
    EXPECT_FALSE(c.ed25519Verify(sig.data(), bad.data(), bad.size(), pub.data()));
}

TEST(SodiumCrypto, Ed25519WrongKeyRejected)
{
    infra::SodiumCrypto c;
    std::array<std::uint8_t, 32> pub1{}, pub2{};
    std::array<std::uint8_t, 64> priv1{}, priv2{};
    c.ed25519Keypair(pub1.data(), priv1.data());
    c.ed25519Keypair(pub2.data(), priv2.data());

    const std::array<std::uint8_t, 3> msg = {'a', 'b', 'c'};
    std::array<std::uint8_t, 64> sig{};
    c.ed25519Sign(sig.data(), msg.data(), msg.size(), priv1.data());

    EXPECT_TRUE(c.ed25519Verify(sig.data(), msg.data(), msg.size(), pub1.data()));
    EXPECT_FALSE(c.ed25519Verify(sig.data(), msg.data(), msg.size(), pub2.data()));
}

namespace
{

using infra::FakeRandom;
using infra::ICrypto;
using infra::SodiumCrypto;

using Key = std::array<std::uint8_t, ICrypto::kAeadKeyBytes>;
using Nonce = std::array<std::uint8_t, ICrypto::kAeadNonceBytes>;
using Tag = std::array<std::uint8_t, ICrypto::kAeadTagBytes>;

Key make_key(std::uint8_t seed)
{
    Key k{};
    for (std::size_t i = 0; i < k.size(); ++i)
        k[i] = static_cast<std::uint8_t>(seed + i);
    return k;
}

std::vector<std::uint8_t> make_bytes(std::size_t size)
{
    std::vector<std::uint8_t> v(size);
    for (std::size_t i = 0; i < size; ++i)
        v[i] = static_cast<std::uint8_t>(i * 31 + 7);
    return v;
}

class AeadTest : public ::testing::Test
{
  protected:
    SodiumCrypto crypto;
    FakeRandom rng{0xAB}; // fixed seed -> reproducible failures

    Nonce fresh_nonce()
    {
        Nonce n{};
        rng.fill(n.data(), n.size());
        return n;
    }

    std::pair<std::vector<std::uint8_t>, Tag> seal(const std::vector<std::uint8_t>& pt, const Key& key, const Nonce& nonce)
    {
        std::vector<std::uint8_t> ct(pt.size());
        Tag tag{};
        crypto.aeadEncrypt(ct.data(), tag.data(), pt.data(), pt.size(), nullptr, 0, nonce.data(), key.data());
        return {std::move(ct), tag};
    }

    bool open(const std::vector<std::uint8_t>& ct, const Tag& tag, std::vector<std::uint8_t>& out, const Key& key, const Nonce& nonce)
    {
        out.assign(ct.size(), 0);
        return crypto.aeadDecrypt(out.data(), ct.data(), ct.size(), tag.data(), nullptr, 0, nonce.data(), key.data());
    }
};

std::vector<std::uint8_t> from_hex(const std::string& hex)
{
    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2)
        out.push_back(static_cast<std::uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    return out;
}

} // namespace

TEST_F(AeadTest, RoundTrip)
{
    const auto key = make_key(1);
    const auto nonce = fresh_nonce();

    for (const std::size_t size : {0u, 1u, 16u, 1024u, 1u << 20})
    {
        const auto pt = make_bytes(size);
        const auto [ct, tag] = seal(pt, key, nonce);
        ASSERT_EQ(ct.size(), pt.size());

        std::vector<std::uint8_t> out;
        ASSERT_TRUE(open(ct, tag, out, key, nonce)) << "size=" << size;
        EXPECT_EQ(out, pt) << "size=" << size;
    }
}

TEST_F(AeadTest, Tamper)
{
    const auto key = make_key(3);
    const auto nonce = fresh_nonce();
    const auto pt = make_bytes(32);
    const auto [ct, tag] = seal(pt, key, nonce);

    std::vector<std::uint8_t> out;

    for (std::size_t i = 0; i < ct.size(); ++i)
    {
        auto t = ct;
        t[i] ^= 1;
        EXPECT_FALSE(open(t, tag, out, key, nonce)) << "ct byte " << i;
    }
    for (std::size_t i = 0; i < tag.size(); ++i)
    {
        auto t = tag;
        t[i] ^= 1;
        EXPECT_FALSE(open(ct, t, out, key, nonce)) << "tag byte " << i;
    }
}

TEST_F(AeadTest, WrongKey)
{
    const auto key = make_key(5);
    const auto wrong_key = make_key(6);
    const auto nonce = fresh_nonce();
    const auto pt = make_bytes(64);
    const auto [ct, tag] = seal(pt, key, nonce);

    std::vector<std::uint8_t> out;
    EXPECT_FALSE(open(ct, tag, out, wrong_key, nonce));
}

// X25519 (RFC 7748)

TEST(SodiumCrypto, X25519Rfc7748ScalarMultVector1)
{
    // RFC 7748 §5.2, vector 1.
    const auto k = from_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    const auto u = from_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    const auto expected = from_hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");

    std::array<std::uint8_t, infra::ICrypto::kX25519Bytes> out{};
    infra::SodiumCrypto c;
    c.x25519(out.data(), k.data(), u.data());

    EXPECT_EQ(std::vector<std::uint8_t>(out.begin(), out.end()), expected);
}

TEST(SodiumCrypto, X25519Rfc7748SharedSecret)
{
    // RFC 7748 §6.1: Alice's private × Bob's public.
    const auto alice_priv = from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const auto bob_pub = from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    const auto expected = from_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    std::array<std::uint8_t, infra::ICrypto::kX25519Bytes> out{};
    infra::SodiumCrypto c;
    c.x25519(out.data(), alice_priv.data(), bob_pub.data());

    EXPECT_EQ(std::vector<std::uint8_t>(out.begin(), out.end()), expected);
}

TEST(SodiumCrypto, X25519InvalidPublicKeyProducesZeros)
{
    // Low-order point: all zeros. Per Noise §12.1 the output is all-zeros.
    const auto priv = from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    std::array<std::uint8_t, infra::ICrypto::kX25519Bytes> zero_pub{};

    std::array<std::uint8_t, infra::ICrypto::kX25519Bytes> out{};
    infra::SodiumCrypto c;
    c.x25519(out.data(), priv.data(), zero_pub.data());

    std::array<std::uint8_t, infra::ICrypto::kX25519Bytes> expected{};
    EXPECT_EQ(out, expected);
}

// HMAC-SHA256 (RFC 4231)

TEST(SodiumCrypto, HmacSha256Rfc4231Case1)
{
    // RFC 4231 §4.2: key = 20 × 0x0b, data = "Hi There".
    const auto key = from_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const auto data = from_hex("4869205468657265");
    const auto expected = from_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    std::array<std::uint8_t, infra::ICrypto::kHmacSha256Bytes> out{};
    infra::SodiumCrypto c;
    c.hmacSha256(out.data(), key.data(), key.size(), data.data(), data.size());

    EXPECT_EQ(std::vector<std::uint8_t>(out.begin(), out.end()), expected);
}

TEST(SodiumCrypto, HmacSha256Rfc4231Case2)
{
    // RFC 4231 §4.3: key = "Jefe", data = "what do ya want for nothing?".
    const auto key = from_hex("4a656665");
    const auto data = from_hex("7768617420646f2079612077616e7420666f72206e6f7468696e673f");
    const auto expected = from_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    std::array<std::uint8_t, infra::ICrypto::kHmacSha256Bytes> out{};
    infra::SodiumCrypto c;
    c.hmacSha256(out.data(), key.data(), key.size(), data.data(), data.size());

    EXPECT_EQ(std::vector<std::uint8_t>(out.begin(), out.end()), expected);
}

// HKDF-SHA256 (RFC 5869)

TEST(SodiumCrypto, HkdfSha256Rfc5869Case3)
{
    // RFC 5869 A.3: salt = empty, info = empty, L = 42.
    const auto ikm = from_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const auto expected1 = from_hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d");
    const auto expected2 = from_hex("9d201395faa4b61a96c8");

    std::array<std::uint8_t, 64> out{};
    infra::SodiumCrypto c;
    c.hkdfSha256(out.data(), nullptr, 0, ikm.data(), ikm.size(), 2);

    // Verify T(1) — bytes 0..31
    EXPECT_EQ(std::vector<std::uint8_t>(out.begin(), out.begin() + 32), expected1);

    // Verify the first 10 bytes T(2) — bytes 32..41 (total L = 42 bytes in RFC 5869 A.3)
    EXPECT_EQ(std::vector<std::uint8_t>(out.begin() + 32, out.begin() + 42), expected2);
}

// ChaCha20-Poly1305 (RFC 7539)

TEST(SodiumCrypto, ChaCha20Poly1305Rfc7539Section2_8_2)
{
    // RFC 7539 §2.8.2.
    const auto key = from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const auto nonce = from_hex("070000004041424344454647");
    const auto aad = from_hex("50515253c0c1c2c3c4c5c6c7");
    const auto plain = from_hex("4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
                                "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
                                "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
                                "637265656e20776f756c642062652069742e");

    const auto expected_ct = from_hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                                      "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                                      "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                                      "3ff4def08e4b7a9de576d26586cec64b6116");
    const auto expected_tag = from_hex("1ae10b594f09e26a7e902ecbd0600691");

    std::vector<std::uint8_t> ct(plain.size());
    std::array<std::uint8_t, infra::ICrypto::kChaChaPolyTagBytes> tag{};

    infra::SodiumCrypto c;
    c.chacha20poly1305Encrypt(ct.data(), tag.data(), plain.data(), plain.size(), aad.data(), aad.size(), nonce.data(), key.data());

    EXPECT_EQ(ct, expected_ct);
    EXPECT_EQ(std::vector<std::uint8_t>(tag.begin(), tag.end()), expected_tag);

    // Round-trip.
    std::vector<std::uint8_t> decrypted(plain.size());
    ASSERT_TRUE(c.chacha20poly1305Decrypt(decrypted.data(), ct.data(), ct.size(), tag.data(), aad.data(), aad.size(), nonce.data(), key.data()));
    EXPECT_EQ(decrypted, plain);
}

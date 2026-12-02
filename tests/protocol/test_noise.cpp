#include <gtest/gtest.h>

#include "infra/crypto/sodium_crypto.h"
#include "protocol/noise_session.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

namespace
{

using Bytes = std::vector<std::uint8_t>;
using Key = std::array<std::uint8_t, 32>;

// ------------------------------------------------------------
// Hex helpers
// ------------------------------------------------------------

Bytes from_hex(const std::string& hex)
{
    EXPECT_EQ(hex.size() % 2, 0u);

    Bytes result;
    result.reserve(hex.size() / 2);

    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
    {
        result.push_back(static_cast<std::uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    }

    return result;
}

Key key_from_hex(const std::string& hex)
{
    const auto bytes = from_hex(hex);
    EXPECT_EQ(bytes.size(), 32u);

    Key key{};
    std::copy_n(bytes.begin(), std::min(bytes.size(), key.size()), key.begin());
    return key;
}

// ------------------------------------------------------------
// Deterministic ICrypto.
//
// Only x25519Keypair() is replaced.
// All cryptographic primitives are delegated to SodiumCrypto.
// ------------------------------------------------------------

class VectorCrypto final : public infra::ICrypto
{
  public:
    explicit VectorCrypto(std::deque<Key> ephemeral_keys) : ephemeral_keys_(std::move(ephemeral_keys)) {}

    void sha256(std::uint8_t* out, const std::uint8_t* in, std::size_t n) override { crypto_.sha256(out, in, n); }

    void ed25519Keypair(std::uint8_t* pub, std::uint8_t* priv) override { crypto_.ed25519Keypair(pub, priv); }

    void ed25519Sign(std::uint8_t* sig, const std::uint8_t* msg, std::size_t msgLen, const std::uint8_t* priv) override { crypto_.ed25519Sign(sig, msg, msgLen, priv); }

    bool ed25519Verify(const std::uint8_t* sig, const std::uint8_t* msg, std::size_t msgLen, const std::uint8_t* pub) override
    {
        return crypto_.ed25519Verify(sig, msg, msgLen, pub);
    }

    void aeadEncrypt(std::uint8_t* ciphertext, std::uint8_t* tag, const std::uint8_t* plaintext, std::size_t plaintextLen, const std::uint8_t* aad, std::size_t aadLen,
                     const std::uint8_t* nonce, const std::uint8_t* key) override
    {
        crypto_.aeadEncrypt(ciphertext, tag, plaintext, plaintextLen, aad, aadLen, nonce, key);
    }

    bool aeadDecrypt(std::uint8_t* plaintext, const std::uint8_t* ciphertext, std::size_t ciphertextLen, const std::uint8_t* tag, const std::uint8_t* aad, std::size_t aadLen,
                     const std::uint8_t* nonce, const std::uint8_t* key) override
    {
        return crypto_.aeadDecrypt(plaintext, ciphertext, ciphertextLen, tag, aad, aadLen, nonce, key);
    }

    void x25519Keypair(std::uint8_t* pub, std::uint8_t* priv) override
    {
        if (ephemeral_keys_.empty())
        {
            ADD_FAILURE() << "Unexpected X25519 keypair generation";
            return;
        }

        const Key private_key = ephemeral_keys_.front();
        ephemeral_keys_.pop_front();

        // X25519 basepoint = 9.
        Key basepoint{};
        basepoint[0] = 9;

        std::copy(private_key.begin(), private_key.end(), priv);
        crypto_.x25519(pub, private_key.data(), basepoint.data());
    }

    void x25519(std::uint8_t* out, const std::uint8_t* private_key, const std::uint8_t* public_key) override { crypto_.x25519(out, private_key, public_key); }

    void hmacSha256(std::uint8_t* out, const std::uint8_t* key, std::size_t keyLen, const std::uint8_t* data, std::size_t dataLen) override
    {
        crypto_.hmacSha256(out, key, keyLen, data, dataLen);
    }

    void hkdfSha256(std::uint8_t* out, const std::uint8_t* salt, std::size_t saltLen, const std::uint8_t* ikm, std::size_t ikmLen, std::size_t num_outputs) override
    {
        crypto_.hkdfSha256(out, salt, saltLen, ikm, ikmLen, num_outputs);
    }

    void chacha20poly1305Encrypt(std::uint8_t* ciphertext, std::uint8_t* tag, const std::uint8_t* plaintext, std::size_t plaintextLen, const std::uint8_t* aad, std::size_t aadLen,
                                 const std::uint8_t* nonce, const std::uint8_t* key) override
    {
        crypto_.chacha20poly1305Encrypt(ciphertext, tag, plaintext, plaintextLen, aad, aadLen, nonce, key);
    }

    bool chacha20poly1305Decrypt(std::uint8_t* plaintext, const std::uint8_t* ciphertext, std::size_t ciphertextLen, const std::uint8_t* tag, const std::uint8_t* aad,
                                 std::size_t aadLen, const std::uint8_t* nonce, const std::uint8_t* key) override
    {
        return crypto_.chacha20poly1305Decrypt(plaintext, ciphertext, ciphertextLen, tag, aad, aadLen, nonce, key);
    }

    bool all_ephemeral_keys_used() const { return ephemeral_keys_.empty(); }

  private:
    infra::SodiumCrypto crypto_;
    std::deque<Key> ephemeral_keys_;
};

Key make_test_key(std::uint8_t value)
{
    Key key{};
    key.fill(value);
    return key;
}

void complete_handshake(protocol::NoiseSession& initiator, protocol::NoiseSession& responder)
{
    auto message1 = initiator.start_handshake();
    ASSERT_TRUE(message1);

    auto step2 = responder.process_handshake_message(message1.value());
    ASSERT_TRUE(step2);
    ASSERT_TRUE(step2.value().response.has_value());

    auto step3 = initiator.process_handshake_message(*step2.value().response);
    ASSERT_TRUE(step3);
    ASSERT_TRUE(step3.value().response.has_value());

    auto step4 = responder.process_handshake_message(*step3.value().response);
    ASSERT_TRUE(step4);

    EXPECT_FALSE(step4.value().response.has_value());
    EXPECT_TRUE(initiator.is_handshake_complete());
    EXPECT_TRUE(responder.is_handshake_complete());
}

// ------------------------------------------------------------
// Static keypair helper
//
// Assumes Cacophony init_static / resp_static fields contain
// X25519 private keys.
// ------------------------------------------------------------

infra::X25519Keypair make_keypair(infra::ICrypto& crypto, const Key& private_key)
{
    infra::X25519Keypair result{};

    result.private_key = private_key;

    Key basepoint{};
    basepoint[0] = 9;

    crypto.x25519(result.public_key.data(), result.private_key.data(), basepoint.data());

    return result;
}

TEST(NoiseSessionVectorTest, NoiseXX25519ChaChaPolySHA256)
{
    using namespace protocol;

    const Bytes prologue = from_hex("4a6f686e2047616c74");

    const Bytes payload1 = from_hex("4c756477696720766f6e204d69736573");
    const Bytes payload2 = from_hex("4d757272617920526f746862617264");
    const Bytes payload3 = from_hex("462e20412e20486179656b");

    const Bytes expected_message1 = from_hex("ca35def5ae56cec33dc2036731ab1489"
                                             "6bc4c75dbb07a61f879f8e3afa4c7944"
                                             "4c756477696720766f6e204d69736573");

    const Bytes expected_message2 = from_hex("95ebc60d2b1fa672c1f46a8aa265ef51"
                                             "bfe38e7ccb39ec5be34069f144808843"
                                             "81cbad1f276e038c48378ffce2b65285"
                                             "e08d6b68aaa3629a5a8639392490e5b9"
                                             "bd5269c2f1e4f488ed8831161f19b781"
                                             "5528f8982ffe09be9b5c412f8a0db50f"
                                             "8814c7194e83f23dbd8d162c9326ad");

    const Bytes expected_message3 = from_hex("c7195ffacac1307ff99046f219750fc4"
                                             "7693e23c3cb08b89c2af808b444850a8"
                                             "0ae475b9df0f169ae80a89be0865b57f"
                                             "58c9fea0d4ec82a286427402f113e4b"
                                             "6ae769a1d95941d49b25030");

    // Vector private keys.
    const Key initiator_static_private = key_from_hex("e61ef9919cde45dd5f82166404bd08e3"
                                                      "8bceb5dfdfded0a34c8df7ed542214d1");

    const Key responder_static_private = key_from_hex("4a3acbfdb163dec651dfa3194dece676"
                                                      "d437029c62a408b4c5ea9114246e4893");

    const Key initiator_ephemeral_private = key_from_hex("893e28b9dc6ca8d611ab664754b8ceb7"
                                                         "bac5117349a4439a6b0569da977c464a");

    const Key responder_ephemeral_private = key_from_hex("bbdb4cdbd309f1a1f2e1456967fe288c"
                                                         "add6f712d65dc7b7793d5e63da6b375b");

    // Each side gets its own deterministic crypto adapter.
    VectorCrypto initiator_crypto({initiator_ephemeral_private});

    VectorCrypto responder_crypto({responder_ephemeral_private});

    const auto initiator_static = make_keypair(initiator_crypto, initiator_static_private);

    const auto responder_static = make_keypair(responder_crypto, responder_static_private);

    NoiseSession initiator(NoiseSession::Role::Initiator, initiator_static, initiator_crypto, prologue);

    NoiseSession responder(NoiseSession::Role::Responder, responder_static, responder_crypto, prologue);

    // --------------------------------------------------------
    // Message 1: initiator -> responder
    // --------------------------------------------------------

    auto message1_result = initiator.start_handshake(payload1);

    ASSERT_TRUE(message1_result);

    const Bytes message1 = message1_result.value();

    EXPECT_EQ(message1, expected_message1);

    // --------------------------------------------------------
    // Message 2: responder -> initiator
    // --------------------------------------------------------

    auto step2_result = responder.process_handshake_message(message1, payload2);

    ASSERT_TRUE(step2_result);

    auto& step2 = step2_result.value();

    ASSERT_TRUE(step2.response.has_value());

    const Bytes message2 = *step2.response;

    EXPECT_EQ(message2, expected_message2);
    EXPECT_EQ(step2.payload, payload1);

    // --------------------------------------------------------
    // Message 3: initiator -> responder
    // --------------------------------------------------------

    auto step3_result = initiator.process_handshake_message(message2, payload3);

    ASSERT_TRUE(step3_result);

    auto& step3 = step3_result.value();

    ASSERT_TRUE(step3.response.has_value());

    const Bytes message3 = *step3.response;

    EXPECT_EQ(message3, expected_message3);
    EXPECT_EQ(step3.payload, payload2);

    // --------------------------------------------------------
    // Responder processes message 3
    // --------------------------------------------------------

    auto step4_result = responder.process_handshake_message(message3);

    ASSERT_TRUE(step4_result);

    auto& step4 = step4_result.value();

    EXPECT_FALSE(step4.response.has_value());
    EXPECT_EQ(step4.payload, payload3);

    EXPECT_TRUE(initiator.is_handshake_complete());
    EXPECT_TRUE(responder.is_handshake_complete());

    // ---- Transport messages ----

    const auto transport_payload1 = from_hex("4361726c204d656e676572");

    const auto transport_payload2 = from_hex("4a65616e2d426170746973746520536179");

    const auto transport_payload3 = from_hex("457567656e2042f6686d20766f6e2042617765726b");

    const auto expected_transport1 = from_hex("96763ed773f8e47bb3712f0e29b3060f"
                                              "fc956ffc146cee53d5e1df");

    const auto expected_transport2 = from_hex("3e40f15f6f3a46ae446b253bf8b1d9ff"
                                              "b6ed9b174d272328ff91a7e2e5c79c07f5");

    const auto expected_transport3 = from_hex("eb3f3515110702e047a6c9da4478b6ea"
                                              "d94873c11c0f2d710ddb3f09fce024b3a58502ae3f");

    // 1. Responder -> Initiator

    auto sealed1 = responder.seal(transport_payload1);
    ASSERT_TRUE(sealed1);

    EXPECT_EQ(sealed1.value(), expected_transport1);

    auto opened1 = initiator.open(sealed1.value());
    ASSERT_TRUE(opened1);

    EXPECT_EQ(opened1.value(), transport_payload1);

    // 2. Initiator -> Responder

    auto sealed2 = initiator.seal(transport_payload2);
    ASSERT_TRUE(sealed2);

    EXPECT_EQ(sealed2.value(), expected_transport2);

    auto opened2 = responder.open(sealed2.value());
    ASSERT_TRUE(opened2);

    EXPECT_EQ(opened2.value(), transport_payload2);

    // 3. Responder -> Initiator

    auto sealed3 = responder.seal(transport_payload3);
    ASSERT_TRUE(sealed3);

    EXPECT_EQ(sealed3.value(), expected_transport3);

    auto opened3 = initiator.open(sealed3.value());
    ASSERT_TRUE(opened3);

    EXPECT_EQ(opened3.value(), transport_payload3);

    EXPECT_TRUE(initiator_crypto.all_ephemeral_keys_used());
    EXPECT_TRUE(responder_crypto.all_ephemeral_keys_used());
}

TEST(NoiseMitmTest, IndependentSessionsMustExposeMitmIdentity)
{
    using namespace protocol;

    // Ephemeral keys for four NoiseSession.
    VectorCrypto alice_crypto({make_test_key(1)});
    VectorCrypto mitm_to_alice_crypto({make_test_key(2)});
    VectorCrypto mitm_to_bob_crypto({make_test_key(3)});
    VectorCrypto bob_crypto({make_test_key(4)});

    // Static keys of the parties.
    const auto alice_static = make_keypair(alice_crypto, make_test_key(11));

    const auto bob_static = make_keypair(bob_crypto, make_test_key(22));

    const auto mitm_static = make_keypair(mitm_to_alice_crypto, make_test_key(33));

    // Alice <-> MITM.
    NoiseSession alice(NoiseSession::Role::Initiator, alice_static, alice_crypto);

    NoiseSession mitm_as_responder(NoiseSession::Role::Responder, mitm_static, mitm_to_alice_crypto);

    // MITM <-> Bob.
    NoiseSession mitm_as_initiator(NoiseSession::Role::Initiator, mitm_static, mitm_to_bob_crypto);

    NoiseSession bob(NoiseSession::Role::Responder, bob_static, bob_crypto);

    // A MITM attack completely terminates both independent sessions.
    complete_handshake(alice, mitm_as_responder);
    complete_handshake(mitm_as_initiator, bob);

    ASSERT_TRUE(alice.is_handshake_complete());
    ASSERT_TRUE(bob.is_handshake_complete());

    ASSERT_TRUE(alice.remote_static_key().has_value());
    ASSERT_TRUE(bob.remote_static_key().has_value());

    // Alice has effectively established a session with the MITM.
    EXPECT_EQ(*alice.remote_static_key(), mitm_static.public_key);

    // Bob also established a session with the MITM.
    EXPECT_EQ(*bob.remote_static_key(), mitm_static.public_key);

    // The expected keys of the actual parties do not match
    // keys got in Noise handshake.
    EXPECT_NE(*alice.remote_static_key(), bob_static.public_key);

    EXPECT_NE(*bob.remote_static_key(), alice_static.public_key);

    // Simulation of a trusted key check at the application level.
    const auto alice_accepts_peer = (*alice.remote_static_key() == bob_static.public_key);

    const auto bob_accepts_peer = (*bob.remote_static_key() == alice_static.public_key);

    EXPECT_FALSE(alice_accepts_peer);
    EXPECT_FALSE(bob_accepts_peer);
}

TEST(NoiseMitmTest, ModifiedSecondHandshakeMessageMustBeRejected)
{
    using namespace protocol;

    VectorCrypto initiator_crypto({make_test_key(1)});
    VectorCrypto responder_crypto({make_test_key(2)});

    const auto initiator_static = make_keypair(initiator_crypto, make_test_key(11));

    const auto responder_static = make_keypair(responder_crypto, make_test_key(22));

    NoiseSession initiator(NoiseSession::Role::Initiator, initiator_static, initiator_crypto);

    NoiseSession responder(NoiseSession::Role::Responder, responder_static, responder_crypto);

    auto message1 = initiator.start_handshake();
    ASSERT_TRUE(message1);

    auto step2 = responder.process_handshake_message(message1.value());
    ASSERT_TRUE(step2);
    ASSERT_TRUE(step2.value().response.has_value());

    Bytes modified_message2 = *step2.value().response;

    ASSERT_FALSE(modified_message2.empty());

    modified_message2.back() ^= 0x01;

    auto result = initiator.process_handshake_message(modified_message2);

    EXPECT_FALSE(result);
    EXPECT_FALSE(initiator.is_handshake_complete());
}

TEST(NoiseMitmTest, ModifiedThirdHandshakeMessageMustBeRejected)
{
    using namespace protocol;

    VectorCrypto initiator_crypto({make_test_key(1)});
    VectorCrypto responder_crypto({make_test_key(2)});

    const auto initiator_static = make_keypair(initiator_crypto, make_test_key(11));

    const auto responder_static = make_keypair(responder_crypto, make_test_key(22));

    NoiseSession initiator(NoiseSession::Role::Initiator, initiator_static, initiator_crypto);

    NoiseSession responder(NoiseSession::Role::Responder, responder_static, responder_crypto);

    auto message1 = initiator.start_handshake();
    ASSERT_TRUE(message1);

    auto step2 = responder.process_handshake_message(message1.value());
    ASSERT_TRUE(step2);
    ASSERT_TRUE(step2.value().response.has_value());

    auto step3 = initiator.process_handshake_message(*step2.value().response);

    ASSERT_TRUE(step3);
    ASSERT_TRUE(step3.value().response.has_value());

    Bytes modified_message3 = *step3.value().response;

    ASSERT_FALSE(modified_message3.empty());

    modified_message3.back() ^= 0x01;

    auto result = responder.process_handshake_message(modified_message3);

    EXPECT_FALSE(result);
    EXPECT_FALSE(responder.is_handshake_complete());
}

TEST(NoiseMitmTest, ModifiedTransportMessageMustBeRejected)
{
    using namespace protocol;

    VectorCrypto initiator_crypto({make_test_key(1)});
    VectorCrypto responder_crypto({make_test_key(2)});

    const auto initiator_static = make_keypair(initiator_crypto, make_test_key(11));

    const auto responder_static = make_keypair(responder_crypto, make_test_key(22));

    NoiseSession initiator(NoiseSession::Role::Initiator, initiator_static, initiator_crypto);

    NoiseSession responder(NoiseSession::Role::Responder, responder_static, responder_crypto);

    complete_handshake(initiator, responder);

    const Bytes plaintext = {'s', 'e', 'c', 'r', 'e', 't', ' ', 'm', 'e', 's', 's', 'a', 'g', 'e'};

    auto sealed = initiator.seal(plaintext);
    ASSERT_TRUE(sealed);

    const Bytes original_ciphertext = sealed.value();

    Bytes modified_ciphertext = original_ciphertext;
    ASSERT_FALSE(modified_ciphertext.empty());

    modified_ciphertext[0] ^= 0x01;

    auto modified_result = responder.open(modified_ciphertext);

    EXPECT_FALSE(modified_result);

    auto original_result = responder.open(original_ciphertext);

    ASSERT_TRUE(original_result);
    EXPECT_EQ(original_result.value(), plaintext);
}

} // namespace

#include <gtest/gtest.h>

#include <array>
#include <cstdint>

#include "app/event_bus.h"
#include "app/peer_registry.h"
#include "infra/crypto/i_crypto.h"

using namespace app;

// Minimal ICrypto stub for PeerRegistry unit tests.
//
// PeerRegistry calls:
//   - sha256(out, in, n)            -> deterministic stub below
//   - ed25519Verify(sig,msg,len,pub) -> returns verify_result
//
// Everything else is stubbed so the class is concrete.
//
// IMPORTANT: sha256 is NOT a real SHA-256. It is a deterministic
// function of the input.
class FakeCrypto final : public infra::ICrypto
{
  public:
    bool verify_result = true;

    // --- used by PeerRegistry ---

    void sha256(std::uint8_t* out, const std::uint8_t* in, std::size_t n) override
    {
        // Deterministic stub: out[i] = (i < n ? in[i] : 0) ^ (0xA5 + i).
        // Not cryptographic; only for tests.
        for (std::size_t i = 0; i < 32; ++i)
        {
            const std::uint8_t byte = (i < n) ? in[i] : 0;
            out[i] = static_cast<std::uint8_t>(byte ^ (0xA5 + i));
        }
    }

    bool ed25519Verify(const std::uint8_t* /*sig*/, const std::uint8_t* /*msg*/, std::size_t /*msgLen*/, const std::uint8_t* /*pub*/) override { return verify_result; }

    // --- stubs for the rest of ICrypto ---

    void ed25519Keypair(std::uint8_t* /*pub*/, std::uint8_t* /*priv*/) override {}

    void ed25519Sign(std::uint8_t* /*sig*/, const std::uint8_t* /*msg*/, std::size_t /*msgLen*/, const std::uint8_t* /*priv*/) override {}

    void aeadEncrypt(std::uint8_t* /*ciphertext*/, std::uint8_t* /*tag*/, const std::uint8_t* /*plaintext*/, std::size_t /*plaintextLen*/, const std::uint8_t* /*aad*/,
                     std::size_t /*aadLen*/, const std::uint8_t* /*nonce*/, const std::uint8_t* /*key*/) override
    {
    }

    bool aeadDecrypt(std::uint8_t* /*plaintext*/, const std::uint8_t* /*ciphertext*/, std::size_t /*ciphertextLen*/, const std::uint8_t* /*tag*/, const std::uint8_t* /*aad*/,
                     std::size_t /*aadLen*/, const std::uint8_t* /*nonce*/, const std::uint8_t* /*key*/) override
    {
        return true;
    }

    void x25519Keypair(std::uint8_t* /*pub*/, std::uint8_t* /*priv*/) override {}

    void x25519(std::uint8_t* /*out*/, const std::uint8_t* /*private_key*/, const std::uint8_t* /*public_key*/) override {}

    void hmacSha256(std::uint8_t* /*out*/, const std::uint8_t* /*key*/, std::size_t /*keyLen*/, const std::uint8_t* /*data*/, std::size_t /*dataLen*/) override {}

    void hkdfSha256(std::uint8_t* /*out*/, const std::uint8_t* /*salt*/, std::size_t /*saltLen*/, const std::uint8_t* /*ikm*/, std::size_t /*ikmLen*/,
                    std::size_t /*num_outputs*/) override
    {
    }

    void chacha20poly1305Encrypt(std::uint8_t* /*ciphertext*/, std::uint8_t* /*tag*/, const std::uint8_t* /*plaintext*/, std::size_t /*plaintextLen*/, const std::uint8_t* /*aad*/,
                                 std::size_t /*aadLen*/, const std::uint8_t* /*nonce*/, const std::uint8_t* /*key*/) override
    {
    }

    bool chacha20poly1305Decrypt(std::uint8_t* /*plaintext*/, const std::uint8_t* /*ciphertext*/, std::size_t /*ciphertextLen*/, const std::uint8_t* /*tag*/,
                                 const std::uint8_t* /*aad*/, std::size_t /*aadLen*/, const std::uint8_t* /*nonce*/, const std::uint8_t* /*key*/) override
    {
        return true;
    }
};

// --- helpers ---------------------------------------------------------------

std::array<std::uint8_t, 32> pubkey_filled(std::uint8_t v)
{
    std::array<std::uint8_t, 32> k{};
    k.fill(v);
    return k;
}

// Compute the PeerId that PeerRegistry will derive from `pubkey`:
//   digest = crypto.sha256(pubkey)
//   peer_id = PeerId::from_sha256_truncated(digest)
domain::PeerId derive_peer_id(FakeCrypto& crypto, const std::array<std::uint8_t, 32>& pubkey)
{
    std::array<std::uint8_t, 32> digest{};
    crypto.sha256(digest.data(), pubkey.data(), pubkey.size());
    return domain::PeerId::from_sha256_truncated(digest);
}

// Build a valid RegisterVerifyRequest: peer_id is derived from pubkey
// using the same stub sha256 that PeerRegistry uses.
RegisterVerifyRequest make_request(ConnectionId conn_id, FakeCrypto& crypto, const std::array<std::uint8_t, 32>& pubkey)
{
    RegisterVerifyRequest r{};
    r.conn_id = conn_id;
    r.peer_id = derive_peer_id(crypto, pubkey);
    r.pubkey = pubkey;
    r.nonce.fill(0x11);
    r.signature.fill(0x22);
    return r;
}

// --- tests -----------------------------------------------------------------

TEST(PeerRegistry, ValidRegisterPublishesValidAndRegistered)
{
    EventBus bus;
    FakeCrypto crypto;
    PeerRegistry registry(bus, crypto);

    auto pubkey = pubkey_filled(0xAB);
    domain::PeerId pid = derive_peer_id(crypto, pubkey);

    int valid_count = 0;
    int registered_count = 0;
    auto s1 = bus.subscribe<RegisterValid>(
        [&](const RegisterValid& e)
        {
            EXPECT_EQ(e.conn_id, 1u);
            EXPECT_EQ(e.peer_id, pid);
            ++valid_count;
        });
    auto s2 = bus.subscribe<PeerRegistered>(
        [&](const PeerRegistered& e)
        {
            EXPECT_EQ(e.conn_id, 1u);
            EXPECT_EQ(e.peer_id, pid);
            ++registered_count;
        });

    registry.on_register_verify_request(make_request(1, crypto, pubkey));

    EXPECT_EQ(valid_count, 1);
    EXPECT_EQ(registered_count, 1);
    EXPECT_TRUE(registry.is_registered(pid));
    EXPECT_TRUE(registry.is_registered(ConnectionId{1}));
    EXPECT_EQ(registry.conn_for(pid), ConnectionId{1});
    EXPECT_EQ(registry.peer_id_for(ConnectionId{1}), pid);
}

TEST(PeerRegistry, PeerIdMismatchPublishesInvalidProtocolViolation)
{
    EventBus bus;
    FakeCrypto crypto;
    PeerRegistry registry(bus, crypto);

    auto pubkey = pubkey_filled(0xAB);
    domain::PeerId real_pid = derive_peer_id(crypto, pubkey);

    // Claim a PeerId that does not match what the pubkey derives.
    auto raw = real_pid.raw();
    raw[0] ^= 0xFF;
    domain::PeerId wrong_pid = domain::PeerId::from_raw(raw);
    ASSERT_NE(wrong_pid, real_pid);

    RegisterVerifyRequest req{};
    req.conn_id = 1;
    req.peer_id = wrong_pid;
    req.pubkey = pubkey;
    req.nonce.fill(0x11);
    req.signature.fill(0x22);

    int invalid_count = 0;
    auto s = bus.subscribe<RegisterInvalid>(
        [&](const RegisterInvalid& e)
        {
            EXPECT_EQ(e.conn_id, 1u);
            EXPECT_EQ(e.error, domain::ConnectionErrorCode::ProtocolViolation);
            ++invalid_count;
        });

    registry.on_register_verify_request(req);

    EXPECT_EQ(invalid_count, 1);
    EXPECT_FALSE(registry.is_registered(wrong_pid));
}

TEST(PeerRegistry, BadSignaturePublishesInvalidProtocolViolation)
{
    EventBus bus;
    FakeCrypto crypto;
    crypto.verify_result = false;
    PeerRegistry registry(bus, crypto);

    auto pubkey = pubkey_filled(0xAB);
    domain::PeerId pid = derive_peer_id(crypto, pubkey);

    int invalid_count = 0;
    auto s = bus.subscribe<RegisterInvalid>(
        [&](const RegisterInvalid& e)
        {
            EXPECT_EQ(e.conn_id, 1u);
            EXPECT_EQ(e.error, domain::ConnectionErrorCode::ProtocolViolation);
            ++invalid_count;
        });

    registry.on_register_verify_request(make_request(1, crypto, pubkey));

    EXPECT_EQ(invalid_count, 1);
    EXPECT_FALSE(registry.is_registered(pid));
}

TEST(PeerRegistry, DuplicatePeerIdPublishesAlreadyRegistered)
{
    EventBus bus;
    FakeCrypto crypto;
    PeerRegistry registry(bus, crypto);

    auto pubkey = pubkey_filled(0xAB);
    domain::PeerId pid = derive_peer_id(crypto, pubkey);

    registry.on_register_verify_request(make_request(1, crypto, pubkey));
    ASSERT_TRUE(registry.is_registered(pid));

    int invalid_count = 0;
    auto s = bus.subscribe<RegisterInvalid>(
        [&](const RegisterInvalid& e)
        {
            EXPECT_EQ(e.conn_id, 2u);
            EXPECT_EQ(e.error, domain::ConnectionErrorCode::AlreadyRegistered);
            ++invalid_count;
        });

    registry.on_register_verify_request(make_request(2, crypto, pubkey));

    EXPECT_EQ(invalid_count, 1);
    EXPECT_EQ(registry.conn_for(pid), ConnectionId{1}); // original kept
    EXPECT_FALSE(registry.is_registered(ConnectionId{2}));
}

TEST(PeerRegistry, ConnectionFailedUnregistersAndPublishesUnregistered)
{
    EventBus bus;
    FakeCrypto crypto;
    PeerRegistry registry(bus, crypto);

    auto pubkey = pubkey_filled(0xAB);
    domain::PeerId pid = derive_peer_id(crypto, pubkey);

    registry.on_register_verify_request(make_request(1, crypto, pubkey));
    ASSERT_TRUE(registry.is_registered(pid));

    int unregistered_count = 0;
    auto s = bus.subscribe<PeerUnregistered>(
        [&](const PeerUnregistered& e)
        {
            EXPECT_EQ(e.peer_id, pid);
            ++unregistered_count;
        });

    registry.on_connection_failed(ConnectionFailed{1, domain::ConnectionErrorCode::None});

    EXPECT_EQ(unregistered_count, 1);
    EXPECT_FALSE(registry.is_registered(pid));
    EXPECT_FALSE(registry.is_registered(ConnectionId{1}));
    EXPECT_FALSE(registry.conn_for(pid).has_value());
    EXPECT_FALSE(registry.peer_id_for(ConnectionId{1}).has_value());
}

TEST(PeerRegistry, DoubleConnectionFailedIsIdempotent)
{
    EventBus bus;
    FakeCrypto crypto;
    PeerRegistry registry(bus, crypto);

    auto pubkey = pubkey_filled(0xAB);
    domain::PeerId pid = derive_peer_id(crypto, pubkey);

    registry.on_register_verify_request(make_request(1, crypto, pubkey));

    int unregistered_count = 0;
    auto s = bus.subscribe<PeerUnregistered>([&](const PeerUnregistered&) { ++unregistered_count; });

    registry.on_connection_failed(ConnectionFailed{1, domain::ConnectionErrorCode::None});
    registry.on_connection_failed(ConnectionFailed{1, domain::ConnectionErrorCode::None});

    EXPECT_EQ(unregistered_count, 1);
}

TEST(PeerRegistry, ConnectionFailedForUnknownConnectionIsNoOp)
{
    EventBus bus;
    FakeCrypto crypto;
    PeerRegistry registry(bus, crypto);

    int unregistered_count = 0;
    auto s = bus.subscribe<PeerUnregistered>([&](const PeerUnregistered&) { ++unregistered_count; });

    registry.on_connection_failed(ConnectionFailed{42, domain::ConnectionErrorCode::None});

    EXPECT_EQ(unregistered_count, 0);
}

TEST(PeerRegistry, PeerDeadUnregisters)
{
    EventBus bus;
    FakeCrypto crypto;
    PeerRegistry registry(bus, crypto);

    auto pubkey = pubkey_filled(0xAB);
    domain::PeerId pid = derive_peer_id(crypto, pubkey);

    registry.on_register_verify_request(make_request(1, crypto, pubkey));
    ASSERT_TRUE(registry.is_registered(pid));

    int unregistered_count = 0;
    auto s = bus.subscribe<PeerUnregistered>(
        [&](const PeerUnregistered& e)
        {
            EXPECT_EQ(e.peer_id, pid);
            ++unregistered_count;
        });

    registry.on_peer_dead(PeerDead{pid, 1});

    EXPECT_EQ(unregistered_count, 1);
    EXPECT_FALSE(registry.is_registered(pid));
}

TEST(PeerRegistry, PeerDeadThenConnectionFailedIsIdempotent)
{
    EventBus bus;
    FakeCrypto crypto;
    PeerRegistry registry(bus, crypto);

    auto pubkey = pubkey_filled(0xAB);
    domain::PeerId pid = derive_peer_id(crypto, pubkey);

    registry.on_register_verify_request(make_request(1, crypto, pubkey));

    int unregistered_count = 0;
    auto s = bus.subscribe<PeerUnregistered>([&](const PeerUnregistered&) { ++unregistered_count; });

    registry.on_peer_dead(PeerDead{pid, 1});
    registry.on_connection_failed(ConnectionFailed{1, domain::ConnectionErrorCode::None});

    EXPECT_EQ(unregistered_count, 1);
}

TEST(PeerRegistry, CanReregisterAfterDisconnect)
{
    EventBus bus;
    FakeCrypto crypto;
    PeerRegistry registry(bus, crypto);

    auto pubkey = pubkey_filled(0xAB);
    domain::PeerId pid = derive_peer_id(crypto, pubkey);

    registry.on_register_verify_request(make_request(1, crypto, pubkey));
    registry.on_connection_failed(ConnectionFailed{1, domain::ConnectionErrorCode::None});

    int valid_count = 0;
    auto s = bus.subscribe<RegisterValid>(
        [&](const RegisterValid& e)
        {
            EXPECT_EQ(e.conn_id, 2u);
            ++valid_count;
        });

    registry.on_register_verify_request(make_request(2, crypto, pubkey));

    EXPECT_EQ(valid_count, 1);
    EXPECT_TRUE(registry.is_registered(pid));
    EXPECT_EQ(registry.conn_for(pid), ConnectionId{2});
}

TEST(PeerRegistry, TwoDistinctPeersCanBeRegistered)
{
    EventBus bus;
    FakeCrypto crypto;
    PeerRegistry registry(bus, crypto);

    auto pub_a = pubkey_filled(0xAB);
    auto pub_b = pubkey_filled(0xCD);
    domain::PeerId pid_a = derive_peer_id(crypto, pub_a);
    domain::PeerId pid_b = derive_peer_id(crypto, pub_b);
    ASSERT_NE(pid_a, pid_b);

    registry.on_register_verify_request(make_request(1, crypto, pub_a));
    registry.on_register_verify_request(make_request(2, crypto, pub_b));

    EXPECT_TRUE(registry.is_registered(pid_a));
    EXPECT_TRUE(registry.is_registered(pid_b));
    EXPECT_EQ(registry.conn_for(pid_a), ConnectionId{1});
    EXPECT_EQ(registry.conn_for(pid_b), ConnectionId{2});
    EXPECT_EQ(registry.peer_id_for(ConnectionId{1}), pid_a);
    EXPECT_EQ(registry.peer_id_for(ConnectionId{2}), pid_b);
}

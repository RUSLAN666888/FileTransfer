#include <gtest/gtest.h>

#include <asio/io_context.hpp>

#include <array>
#include <cstring>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "app/connection_manager.h"
#include "app/event_bus.h"
#include "app/events.h"
#include "app/peer_registry.h"
#include "domain/value/peer_id.h"
#include "infra/crypto/sodium_crypto.h"
#include "protocol/relay_frame_codec.h"
#include "protocol/relay_payloads.h"
#include "transport/endpoint.h"
#include "transport/tls/tls_connector.h"
#include "transport/tls/tls_context.h"
#include "transport/tls/tls_listener.h"
#include "transport/tls/tls_transport.h"

using namespace app;

// --- helpers ---------------------------------------------------------------

struct RegisterFixture
{
    std::array<std::uint8_t, 32> pubkey{};
    std::array<std::uint8_t, 64> privkey{};
    domain::PeerId peer_id;
    std::array<std::uint8_t, 32> nonce{};
    std::array<std::uint8_t, 64> signature{};
    std::vector<std::uint8_t> payload;
    protocol::RelayFrameCodec::Frame frame;
};

RegisterFixture make_register(infra::ICrypto& crypto, std::uint8_t seed)
{
    RegisterFixture f{};
    crypto.ed25519Keypair(f.pubkey.data(), f.privkey.data());

    std::array<std::uint8_t, 32> digest{};
    crypto.sha256(digest.data(), f.pubkey.data(), f.pubkey.size());
    f.peer_id = domain::PeerId::from_sha256_truncated(digest);

    f.nonce.fill(seed);

    std::vector<std::uint8_t> msg;
    msg.insert(msg.end(), f.peer_id.raw().begin(), f.peer_id.raw().end());
    msg.insert(msg.end(), f.nonce.begin(), f.nonce.end());
    crypto.ed25519Sign(f.signature.data(), msg.data(), msg.size(), f.privkey.data());

    f.payload.resize(16 + 32 + 32 + 64);
    std::memcpy(&f.payload[0], f.peer_id.raw().data(), 16);
    std::memcpy(&f.payload[16], f.pubkey.data(), 32);
    std::memcpy(&f.payload[48], f.nonce.data(), 32);
    std::memcpy(&f.payload[80], f.signature.data(), 64);

    f.frame.type = domain::RelayMessageType::Register;
    f.frame.payload = f.payload;
    return f;
}

// Re-sign a REGISTER fixture with a new nonce (same keypair, same PeerId).
void resign_register(infra::ICrypto& crypto, RegisterFixture& f, std::uint8_t seed)
{
    f.nonce.fill(seed);
    std::vector<std::uint8_t> msg;
    msg.insert(msg.end(), f.peer_id.raw().begin(), f.peer_id.raw().end());
    msg.insert(msg.end(), f.nonce.begin(), f.nonce.end());
    crypto.ed25519Sign(f.signature.data(), msg.data(), msg.size(), f.privkey.data());

    std::memcpy(&f.payload[0], f.peer_id.raw().data(), 16);
    std::memcpy(&f.payload[16], f.pubkey.data(), 32);
    std::memcpy(&f.payload[48], f.nonce.data(), 32);
    std::memcpy(&f.payload[80], f.signature.data(), 64);
    f.frame.payload = f.payload;
}

void client_send(transport::TlsTransport& client, const protocol::RelayFrameCodec::Frame& frame)
{
    auto encoded = protocol::RelayFrameCodec::encode(frame);
    ASSERT_TRUE(encoded.has_value());
    auto bytes = std::make_shared<std::vector<std::uint8_t>>(std::move(encoded.value()));
    client.async_write_some(std::span<const std::uint8_t>(bytes->data(), bytes->size()), std::stop_token{}, [bytes](infra::Result<std::size_t>) {});
}

struct ClientReader
{
    std::vector<std::uint8_t> acc;
    std::optional<protocol::RelayFrameCodec::Frame> last;

    void on_bytes(const std::uint8_t* data, std::size_t n)
    {
        acc.insert(acc.end(), data, data + n);
        while (true)
        {
            if (acc.size() < protocol::RelayFrameCodec::kHeaderSize)
                return;
            const std::uint32_t len = (std::uint32_t(acc[2]) << 24) | (std::uint32_t(acc[3]) << 16) | (std::uint32_t(acc[4]) << 8) | std::uint32_t(acc[5]);
            if (acc.size() < protocol::RelayFrameCodec::kHeaderSize + len)
                return;
            std::vector<std::uint8_t> one(acc.begin(), acc.begin() + static_cast<std::ptrdiff_t>(protocol::RelayFrameCodec::kHeaderSize + len));
            acc.erase(acc.begin(), acc.begin() + static_cast<std::ptrdiff_t>(protocol::RelayFrameCodec::kHeaderSize + len));
            auto d = protocol::RelayFrameCodec::decode(one);
            if (d.has_value())
                last = d.value();
        }
    }
};

template <typename Pred> bool pump_until(asio::io_context& io, Pred pred, int max_polls = 5000)
{
    for (int i = 0; i < max_polls; ++i)
    {
        if (pred())
            return true;
        io.poll();
        io.restart();
    }
    return pred();
}

// Connect a fresh TLS client to the test listener. Pumps io until the
// handshake completes. Returns the connected transport, or nullptr on failure.
std::unique_ptr<transport::TlsTransport> connect_client(asio::io_context& io, std::uint16_t port)
{
    auto client_ctx = transport::TlsContext::create_client();
    if (!client_ctx.has_value())
        return nullptr;

    transport::TlsConnector connector(io, client_ctx.value());

    std::unique_ptr<transport::TlsTransport> client;
    auto ep = transport::Endpoint::from_ipv4({127, 0, 0, 1}, port);
    if (!ep.has_value())
        return nullptr;

    connector.async_connect(ep.value(), std::stop_token{},
                            [&client](infra::Result<std::unique_ptr<transport::TlsTransport>> r)
                            {
                                if (r.has_value())
                                    client = std::move(r.value());
                            });

    pump_until(io, [&] { return client != nullptr; }, 5000);
    return client;
}

// --- fixture ---------------------------------------------------------------

class RegistrationFlowTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        namespace fs = std::filesystem;

        const auto tmp_dir = fs::temp_directory_path();
        const std::string cert = (tmp_dir / "ft_test_registration_cert.pem").string();
        const std::string key = (tmp_dir / "ft_test_registration_key.pem").string();

        fs::remove(cert);
        fs::remove(key);

        auto gen = transport::TlsContext::generate_self_signed_certificate(cert, key, "localhost");
        ASSERT_TRUE(gen.has_value());

        auto server_ctx = transport::TlsContext::create_server(cert, key);
        ASSERT_TRUE(server_ctx.has_value());

        listener_ = std::make_unique<transport::TlsListener>(io_, server_ctx.value());

        auto ep = transport::Endpoint::from_ipv4({127, 0, 0, 1}, 0);
        ASSERT_TRUE(ep.has_value());
        auto opened = listener_->open(ep.value());
        ASSERT_TRUE(opened.has_value());
        port_ = opened.value().port;

        conn_mgr_ = std::make_unique<ConnectionManager>(bus_, *listener_, io_);
        registry_ = std::make_unique<PeerRegistry>(bus_, crypto_);

        subs_.push_back(bus_.subscribe<RegisterVerifyRequest>([this](const RegisterVerifyRequest& e) { registry_->on_register_verify_request(e); }));
        subs_.push_back(bus_.subscribe<ConnectionFailed>([this](const ConnectionFailed& e) { registry_->on_connection_failed(e); }));
        subs_.push_back(bus_.subscribe<PeerDead>([this](const PeerDead& e) { registry_->on_peer_dead(e); }));
        subs_.push_back(bus_.subscribe<RegisterValid>([this](const RegisterValid& e) { conn_mgr_->on_register_valid(e); }));
        subs_.push_back(bus_.subscribe<RegisterInvalid>([this](const RegisterInvalid& e) { conn_mgr_->on_register_invalid(e); }));
        subs_.push_back(bus_.subscribe<SendFrame>([this](const SendFrame& e) { conn_mgr_->on_send_frame(e); }));
        subs_.push_back(bus_.subscribe<FatalError>([this](const FatalError& e) { conn_mgr_->on_fatal_error(e); }));
        subs_.push_back(bus_.subscribe<Shutdown>([this](const Shutdown&) { conn_mgr_->on_shutdown(Shutdown{}); }));

        conn_mgr_->start();
    }

    void TearDown() override
    {
        // Best-effort cleanup. Client and listener are destroyed by the
        // unique_ptr members; sockets close in destructors.
        listener_.reset();
    }

    // Read one frame from the given client. Pumps io until a frame arrives or
    // max_polls runs out.
    bool read_one_frame(transport::TlsTransport& client, ClientReader& reader)
    {
        client_buf_.fill(0);
        reader.last.reset();

        client.async_read_some(std::span<std::uint8_t>(client_buf_.data(), client_buf_.size()), std::stop_token{},
                               [this, &reader](infra::Result<transport::ReadResult> r)
                               {
                                   if (r.has_value() && !r.value().eof)
                                   {
                                       reader.on_bytes(client_buf_.data(), r.value().bytes_transferred);
                                   }
                               });

        return pump_until(io_, [&] { return reader.last.has_value(); });
    }

    asio::io_context io_;
    infra::SodiumCrypto crypto_;
    EventBus bus_;
    std::unique_ptr<transport::TlsListener> listener_;
    std::uint16_t port_ = 0;
    std::unique_ptr<ConnectionManager> conn_mgr_;
    std::unique_ptr<PeerRegistry> registry_;
    std::array<std::uint8_t, 4096> client_buf_{};
    std::vector<EventBus::Subscription> subs_;
};

// --- tests -----------------------------------------------------------------

TEST_F(RegistrationFlowTest, ValidRegisterGetsRegisterOk)
{
    auto client = connect_client(io_, port_);
    ASSERT_NE(client, nullptr);

    auto reg = make_register(crypto_, 0x11);
    client_send(*client, reg.frame);

    ClientReader reader;
    ASSERT_TRUE(read_one_frame(*client, reader));
    EXPECT_EQ(reader.last->type, domain::RelayMessageType::RegisterOk);
    EXPECT_TRUE(reader.last->payload.empty());
    EXPECT_TRUE(registry_->is_registered(reg.peer_id));
}

TEST_F(RegistrationFlowTest, BadSignatureGetsProtocolViolation)
{
    auto client = connect_client(io_, port_);
    ASSERT_NE(client, nullptr);

    auto reg = make_register(crypto_, 0x11);
    reg.payload[80] ^= 0xFF; // corrupt signature
    reg.frame.payload = reg.payload;

    client_send(*client, reg.frame);

    ClientReader reader;
    ASSERT_TRUE(read_one_frame(*client, reader));
    EXPECT_EQ(reader.last->type, domain::RelayMessageType::Error);

    auto err = protocol::decode_error(reader.last->payload);
    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(err->code, static_cast<std::uint16_t>(domain::RelayErrorCode::ProtocolViolation));
    EXPECT_FALSE(registry_->is_registered(reg.peer_id));
}

TEST_F(RegistrationFlowTest, PeerIdMismatchGetsProtocolViolation)
{
    auto client = connect_client(io_, port_);
    ASSERT_NE(client, nullptr);

    auto reg = make_register(crypto_, 0x11);
    reg.payload[0] ^= 0xFF; // corrupt peer_id
    reg.frame.payload = reg.payload;

    client_send(*client, reg.frame);

    ClientReader reader;
    ASSERT_TRUE(read_one_frame(*client, reader));
    EXPECT_EQ(reader.last->type, domain::RelayMessageType::Error);

    auto err = protocol::decode_error(reader.last->payload);
    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(err->code, static_cast<std::uint16_t>(domain::RelayErrorCode::ProtocolViolation));
}

TEST_F(RegistrationFlowTest, DuplicatePeerIdGetsAlreadyRegistered)
{
    auto client1 = connect_client(io_, port_);
    ASSERT_NE(client1, nullptr);

    auto reg = make_register(crypto_, 0x11);
    client_send(*client1, reg.frame);

    ClientReader reader1;
    ASSERT_TRUE(read_one_frame(*client1, reader1));
    ASSERT_EQ(reader1.last->type, domain::RelayMessageType::RegisterOk);
    ASSERT_TRUE(registry_->is_registered(reg.peer_id));

    // Second client, same keypair, fresh nonce.
    auto client2 = connect_client(io_, port_);
    ASSERT_NE(client2, nullptr);

    auto reg2 = reg;
    resign_register(crypto_, reg2, 0x22);
    client_send(*client2, reg2.frame);

    ClientReader reader2;
    ASSERT_TRUE(read_one_frame(*client2, reader2));
    EXPECT_EQ(reader2.last->type, domain::RelayMessageType::Error);
    auto err = protocol::decode_error(reader2.last->payload);
    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(err->code, static_cast<std::uint16_t>(domain::RelayErrorCode::AlreadyRegistered));

    // Original registration intact.
    EXPECT_TRUE(registry_->is_registered(reg.peer_id));
}

TEST_F(RegistrationFlowTest, DisconnectThenReRegister)
{
    auto client1 = connect_client(io_, port_);
    ASSERT_NE(client1, nullptr);

    auto reg = make_register(crypto_, 0x11);
    client_send(*client1, reg.frame);

    ClientReader reader1;
    ASSERT_TRUE(read_one_frame(*client1, reader1));
    ASSERT_EQ(reader1.last->type, domain::RelayMessageType::RegisterOk);
    ASSERT_TRUE(registry_->is_registered(reg.peer_id));

    // Client closes its side.
    client1->close();
    ASSERT_TRUE(pump_until(io_, [&] { return !registry_->is_registered(reg.peer_id); }, 5000));

    // New client, same keypair, fresh nonce.
    auto client2 = connect_client(io_, port_);
    ASSERT_NE(client2, nullptr);

    auto reg2 = reg;
    resign_register(crypto_, reg2, 0x33);
    client_send(*client2, reg2.frame);

    ClientReader reader2;
    ASSERT_TRUE(read_one_frame(*client2, reader2));
    EXPECT_EQ(reader2.last->type, domain::RelayMessageType::RegisterOk);
    EXPECT_TRUE(registry_->is_registered(reg.peer_id));
}

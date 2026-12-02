#include "protocol/noise_session.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>

namespace protocol
{
namespace
{

constexpr std::size_t kKeySize = 32;
constexpr std::size_t kTagSize = 16;
constexpr std::size_t kEphemeralSize = 32;
constexpr std::size_t kEncryptedStaticSize = kKeySize + kTagSize;
constexpr std::size_t kMaxHandshakeMessageSize = 65535;
constexpr std::size_t kMaxTransportMessageSize = 65535;

constexpr char kProtocolName[] = "Noise_XX_25519_ChaChaPoly_SHA256";

void append(std::vector<std::uint8_t>& dst, const std::uint8_t* data, std::size_t size)
{
    if (size != 0)
        dst.insert(dst.end(), data, data + size);
}

void append(std::vector<std::uint8_t>& dst, const std::vector<std::uint8_t>& data) { append(dst, data.data(), data.size()); }

NoiseSession::Key to_key(const std::uint8_t* data)
{
    NoiseSession::Key key{};
    std::copy_n(data, key.size(), key.begin());
    return key;
}

bool is_zero(const NoiseSession::Key& key)
{
    std::uint8_t value = 0;
    for (const auto byte : key)
    {
        value |= byte;
    }
    return value == 0;
}

} // namespace

NoiseSession::NoiseSession(Role role, const infra::X25519Keypair& local_static, infra::ICrypto& crypto, const std::vector<std::uint8_t>& prologue)
    : role_(role), local_static_(local_static), crypto_(crypto)
{
    constexpr std::size_t kHashSize = 32;

    const std::size_t name_size = sizeof(kProtocolName) - 1;

    if (name_size <= kHashSize)
    {
        std::copy_n(reinterpret_cast<const std::uint8_t*>(kProtocolName), name_size, handshake_hash_.begin());
    }
    else
    {
        crypto_.sha256(handshake_hash_.data(), reinterpret_cast<const std::uint8_t*>(kProtocolName), name_size);
    }

    chaining_key_ = handshake_hash_;

    // InitializeSymmetric(protocol_name) is complete.
    // Initialize the handshake hash with the protocol prologue.
    mix_hash(prologue.data(), prologue.size());
}

infra::Error NoiseSession::error(const char* message) { return infra::Error{message}; }

std::array<std::uint8_t, 12> NoiseSession::make_nonce(std::uint64_t counter)
{
    std::array<std::uint8_t, 12> nonce{};

    // Noise nonce: 4 zero bytes followed by LE64(n).
    for (std::size_t i = 0; i < 8; ++i)
    {
        nonce[4 + i] = static_cast<std::uint8_t>((counter >> (8 * i)) & 0xff);
    }

    return nonce;
}

void NoiseSession::mix_hash(const std::uint8_t* data, std::size_t size)
{
    std::vector<std::uint8_t> input;
    input.reserve(handshake_hash_.size() + size);

    append(input, handshake_hash_.data(), handshake_hash_.size());

    if (size != 0)
    {
        append(input, data, size);
    }

    crypto_.sha256(handshake_hash_.data(), input.data(), input.size());
}

infra::Result<void> NoiseSession::mix_key(const Key& input)
{
    std::array<std::uint8_t, 64> output{};

    crypto_.hkdfSha256(output.data(), chaining_key_.data(), chaining_key_.size(), input.data(), input.size(), 2);

    std::copy_n(output.begin(), kKeySize, chaining_key_.begin());
    std::copy_n(output.begin() + kKeySize, kKeySize, handshake_cipher_.key.begin());

    handshake_cipher_.has_key = true;
    handshake_cipher_.nonce = 0;

    return {};
}

infra::Result<NoiseSession::Key> NoiseSession::dh(const Key& private_key, const Key& public_key)
{
    Key shared{};

    crypto_.x25519(shared.data(), private_key.data(), public_key.data());

    // Reject low-order public keys producing an all-zero DH result.
    if (is_zero(shared))
    {
        return error("Noise XX: invalid X25519 public key");
    }

    return shared;
}

infra::Result<std::vector<std::uint8_t>> NoiseSession::encrypt_and_hash(const std::vector<std::uint8_t>& plaintext)
{
    if (!handshake_cipher_.has_key)
    {
        mix_hash(plaintext.data(), plaintext.size());
        return plaintext;
    }

    if (handshake_cipher_.nonce == std::numeric_limits<std::uint64_t>::max())
    {
        return error("Noise XX: handshake nonce exhausted");
    }

    std::vector<std::uint8_t> result(plaintext.size() + kTagSize);

    std::uint8_t* ciphertext = result.data();
    std::uint8_t* tag = result.data() + plaintext.size();

    const auto nonce = make_nonce(handshake_cipher_.nonce);

    crypto_.chacha20poly1305Encrypt(ciphertext, tag, plaintext.data(), plaintext.size(), handshake_hash_.data(), handshake_hash_.size(), nonce.data(),
                                    handshake_cipher_.key.data());

    ++handshake_cipher_.nonce;

    mix_hash(result.data(), result.size());
    return result;
}

infra::Result<std::vector<std::uint8_t>> NoiseSession::decrypt_and_hash(const std::uint8_t* ciphertext, std::size_t size)
{
    if (!handshake_cipher_.has_key)
    {
        std::vector<std::uint8_t> plaintext(ciphertext, ciphertext + size);
        mix_hash(ciphertext, size);
        return plaintext;
    }

    if (size < kTagSize)
    {
        return error("Noise XX: encrypted field is too short");
    }

    if (handshake_cipher_.nonce == std::numeric_limits<std::uint64_t>::max())
    {
        return error("Noise XX: handshake nonce exhausted");
    }

    const std::size_t plaintext_size = size - kTagSize;

    std::vector<std::uint8_t> plaintext(plaintext_size);
    std::uint8_t empty_output = 0;

    const auto nonce = make_nonce(handshake_cipher_.nonce);

    const bool authenticated = crypto_.chacha20poly1305Decrypt(plaintext_size == 0 ? &empty_output : plaintext.data(), ciphertext, plaintext_size, ciphertext + plaintext_size,
                                                               handshake_hash_.data(), handshake_hash_.size(), nonce.data(), handshake_cipher_.key.data());

    if (!authenticated)
    {
        return error("Noise XX: handshake authentication failed");
    }

    ++handshake_cipher_.nonce;

    mix_hash(ciphertext, size);
    return plaintext;
}

infra::Result<void> NoiseSession::split()
{
    std::array<std::uint8_t, 64> output{};

    // Split(): HKDF(ck, empty, 2).
    crypto_.hkdfSha256(output.data(), chaining_key_.data(), chaining_key_.size(), nullptr, 0, 2);

    Key first{};
    Key second{};

    std::copy_n(output.begin(), kKeySize, first.begin());
    std::copy_n(output.begin() + kKeySize, kKeySize, second.begin());

    send_cipher_.has_key = true;
    receive_cipher_.has_key = true;
    send_cipher_.nonce = 0;
    receive_cipher_.nonce = 0;

    if (role_ == Role::Initiator)
    {
        send_cipher_.key = first;
        receive_cipher_.key = second;
    }
    else
    {
        send_cipher_.key = second;
        receive_cipher_.key = first;
    }

    return {};
}

infra::Result<std::vector<std::uint8_t>> NoiseSession::start_handshake(const std::vector<std::uint8_t>& payload)
{
    if (role_ != Role::Initiator)
    {
        return error("Noise XX: only the initiator can start the handshake");
    }

    if (state_ != State::Fresh)
    {
        return error("Noise XX: handshake has already been started");
    }

    if (payload.size() + kEphemeralSize > kMaxHandshakeMessageSize)
    {
        state_ = State::Failed;
        return error("Noise XX: first handshake message is too large");
    }

    infra::X25519Keypair ephemeral{};
    crypto_.x25519Keypair(ephemeral.public_key.data(), ephemeral.private_key.data());

    local_ephemeral_ = ephemeral;

    std::vector<std::uint8_t> message;
    message.reserve(kEphemeralSize + payload.size());

    // XX message 1: -> e, payload
    append(message, ephemeral.public_key.data(), kKeySize);
    mix_hash(ephemeral.public_key.data(), kKeySize);

    auto encrypted_payload = encrypt_and_hash(payload);
    if (!encrypted_payload)
    {
        state_ = State::Failed;
        return encrypted_payload.error();
    }

    append(message, encrypted_payload.value());

    state_ = State::WaitMessage2;
    return message;
}

infra::Result<ISecureChannel::HandshakeStep> NoiseSession::process_handshake_message(const std::vector<std::uint8_t>& wire) { return process_handshake_message(wire, {}); }

infra::Result<ISecureChannel::HandshakeStep> NoiseSession::process_handshake_message(const std::vector<std::uint8_t>& wire, const std::vector<std::uint8_t>& response_payload)
{
    auto fail = [this](const char* message) -> infra::Result<HandshakeStep>
    {
        state_ = State::Failed;
        return error(message);
    };

    if (wire.size() > kMaxHandshakeMessageSize)
    {
        return fail("Noise XX: handshake message is too large");
    }

    if (role_ == Role::Responder && state_ == State::Fresh)
    {
        // ----------------------------------------------------------
        // XX message 1: -> e, payload
        // ----------------------------------------------------------
        if (wire.size() < kEphemeralSize)
        {
            return fail("Noise XX: invalid first handshake message");
        }

        remote_ephemeral_ = to_key(wire.data());
        mix_hash(wire.data(), kEphemeralSize);

        const auto payload_size = wire.size() - kEphemeralSize;

        auto payload = decrypt_and_hash(wire.data() + kEphemeralSize, payload_size);

        if (!payload)
        {
            state_ = State::Failed;
            return payload.error();
        }

        // ----------------------------------------------------------
        // XX message 2: <- e, ee, s, es, payload
        // ----------------------------------------------------------
        infra::X25519Keypair ephemeral{};
        crypto_.x25519Keypair(ephemeral.public_key.data(), ephemeral.private_key.data());

        local_ephemeral_ = ephemeral;

        std::vector<std::uint8_t> response;
        if (response_payload.size() + kEphemeralSize + kEncryptedStaticSize + kTagSize > kMaxHandshakeMessageSize)
        {
            state_ = State::Failed;
            return error("Noise XX: second handshake message is too large");
        }
        response.reserve(kEphemeralSize + kEncryptedStaticSize + kTagSize + response_payload.size());

        append(response, ephemeral.public_key.data(), kKeySize);
        mix_hash(ephemeral.public_key.data(), kKeySize);

        // ee = DH(e, re)
        auto ee = dh(ephemeral.private_key, *remote_ephemeral_);

        if (!ee)
        {
            state_ = State::Failed;
            return ee.error();
        }

        auto mixed_ee = mix_key(ee.value());
        if (!mixed_ee)
        {
            state_ = State::Failed;
            return mixed_ee.error();
        }

        // s
        std::vector<std::uint8_t> static_plain(local_static_.public_key.begin(), local_static_.public_key.end());

        auto encrypted_static = encrypt_and_hash(static_plain);
        if (!encrypted_static)
        {
            state_ = State::Failed;
            return encrypted_static.error();
        }

        append(response, encrypted_static.value());

        // es = DH(s, re)
        auto es = dh(local_static_.private_key, *remote_ephemeral_);

        if (!es)
        {
            state_ = State::Failed;
            return es.error();
        }

        auto mixed_es = mix_key(es.value());
        if (!mixed_es)
        {
            state_ = State::Failed;
            return mixed_es.error();
        }

        auto encrypted_payload = encrypt_and_hash(response_payload);
        if (!encrypted_payload)
        {
            state_ = State::Failed;
            return encrypted_payload.error();
        }
        append(response, encrypted_payload.value());

        state_ = State::WaitMessage3;

        HandshakeStep step;
        step.response = std::move(response);
        step.payload = std::move(payload.value());
        return step;
    }

    if (role_ == Role::Initiator && state_ == State::WaitMessage2)
    {
        // ----------------------------------------------------------
        // XX message 2: <- e, ee, s, es, payload
        // ----------------------------------------------------------
        constexpr std::size_t kMessage2MinimumSize = kEphemeralSize + kEncryptedStaticSize + kTagSize;
        if (wire.size() < kMessage2MinimumSize)
        {
            return fail("Noise XX: invalid second handshake message size");
        }

        remote_ephemeral_ = to_key(wire.data());
        mix_hash(wire.data(), kKeySize);

        // ee = DH(e, re)
        auto ee = dh(local_ephemeral_->private_key, *remote_ephemeral_);

        if (!ee)
        {
            state_ = State::Failed;
            return ee.error();
        }

        auto mixed_ee = mix_key(ee.value());
        if (!mixed_ee)
        {
            state_ = State::Failed;
            return mixed_ee.error();
        }

        // Decrypt remote static key.
        auto remote_static = decrypt_and_hash(wire.data() + kKeySize, kEncryptedStaticSize);

        if (!remote_static)
        {
            state_ = State::Failed;
            return remote_static.error();
        }

        if (remote_static.value().size() != kKeySize)
        {
            return fail("Noise XX: invalid remote static key");
        }

        remote_static_ = to_key(remote_static.value().data());

        // es = DH(e, rs)
        auto es = dh(local_ephemeral_->private_key, *remote_static_);

        if (!es)
        {
            state_ = State::Failed;
            return es.error();
        }

        auto mixed_es = mix_key(es.value());
        if (!mixed_es)
        {
            state_ = State::Failed;
            return mixed_es.error();
        }

        // Decrypt the remaining message-2 payload, including its AEAD tag.
        const std::size_t payload_offset = kKeySize + kEncryptedStaticSize;
        auto payload = decrypt_and_hash(wire.data() + payload_offset, wire.size() - payload_offset);

        if (!payload)
        {
            state_ = State::Failed;
            return payload.error();
        }

        HandshakeStep step;
        step.payload = std::move(payload.value());

        // ----------------------------------------------------------
        // XX message 3: -> s, se, payload
        // ----------------------------------------------------------
        std::vector<std::uint8_t> response;
        if (response_payload.size() + kEncryptedStaticSize + kTagSize > kMaxHandshakeMessageSize)
        {
            state_ = State::Failed;
            return error("Noise XX: third handshake message is too large");
        }
        response.reserve(kEncryptedStaticSize + kTagSize + response_payload.size());

        std::vector<std::uint8_t> static_plain(local_static_.public_key.begin(), local_static_.public_key.end());

        auto encrypted_static = encrypt_and_hash(static_plain);
        if (!encrypted_static)
        {
            state_ = State::Failed;
            return encrypted_static.error();
        }

        append(response, encrypted_static.value());

        // se = DH(s, re)
        auto se = dh(local_static_.private_key, *remote_ephemeral_);

        if (!se)
        {
            state_ = State::Failed;
            return se.error();
        }

        auto mixed_se = mix_key(se.value());
        if (!mixed_se)
        {
            state_ = State::Failed;
            return mixed_se.error();
        }

        auto encrypted_payload = encrypt_and_hash(response_payload);
        if (!encrypted_payload)
        {
            state_ = State::Failed;
            return encrypted_payload.error();
        }
        append(response, encrypted_payload.value());

        auto split_result = split();
        if (!split_result)
        {
            state_ = State::Failed;
            return split_result.error();
        }

        state_ = State::Complete;

        step.response = std::move(response);
        return step;
    }

    if (role_ == Role::Responder && state_ == State::WaitMessage3)
    {
        // ----------------------------------------------------------
        // XX message 3: -> s, se, payload
        // ----------------------------------------------------------
        constexpr std::size_t kMessage3MinimumSize = kEncryptedStaticSize + kTagSize;
        if (wire.size() < kMessage3MinimumSize)
        {
            return fail("Noise XX: invalid third handshake message size");
        }

        auto remote_static = decrypt_and_hash(wire.data(), kEncryptedStaticSize);

        if (!remote_static)
        {
            state_ = State::Failed;
            return remote_static.error();
        }

        if (remote_static.value().size() != kKeySize)
        {
            return fail("Noise XX: invalid remote static key");
        }

        remote_static_ = to_key(remote_static.value().data());

        // se = DH(e, rs)
        auto se = dh(local_ephemeral_->private_key, *remote_static_);

        if (!se)
        {
            state_ = State::Failed;
            return se.error();
        }

        auto mixed_se = mix_key(se.value());
        if (!mixed_se)
        {
            state_ = State::Failed;
            return mixed_se.error();
        }

        const std::size_t payload_offset = kEncryptedStaticSize;
        auto payload = decrypt_and_hash(wire.data() + payload_offset, wire.size() - payload_offset);

        if (!payload)
        {
            state_ = State::Failed;
            return payload.error();
        }

        auto split_result = split();
        if (!split_result)
        {
            state_ = State::Failed;
            return split_result.error();
        }

        state_ = State::Complete;

        HandshakeStep step;
        step.response = std::nullopt;
        step.payload = std::move(payload.value());
        return step;
    }

    return fail("Noise XX: unexpected handshake message for current state");
}

bool NoiseSession::is_handshake_complete() const { return state_ == State::Complete; }

std::optional<domain::PeerId> NoiseSession::remote_peer() const
{
    // Noise XX authenticates the X25519 static key.
    // PeerId is derived from a separate Ed25519 identity key.
    // Their binding must be established by an application-level protocol.
    return std::nullopt;
}

std::optional<NoiseSession::Key> NoiseSession::remote_static_key() const { return remote_static_; }

infra::Result<std::vector<std::uint8_t>> NoiseSession::encrypt_transport(const std::vector<std::uint8_t>& plaintext, CipherState& cipher)
{
    if (!cipher.has_key)
    {
        return error("Noise: transport cipher is not initialized");
    }

    if (cipher.nonce == std::numeric_limits<std::uint64_t>::max())
    {
        return error("Noise: transport nonce exhausted");
    }

    std::vector<std::uint8_t> result(plaintext.size() + kTagSize);

    const auto nonce = make_nonce(cipher.nonce);

    crypto_.chacha20poly1305Encrypt(result.data(), result.data() + plaintext.size(), plaintext.data(), plaintext.size(), nullptr, 0, nonce.data(), cipher.key.data());

    ++cipher.nonce;
    return result;
}

infra::Result<std::vector<std::uint8_t>> NoiseSession::decrypt_transport(const std::vector<std::uint8_t>& ciphertext, CipherState& cipher)
{
    if (!cipher.has_key)
    {
        return error("Noise: transport cipher is not initialized");
    }

    if (ciphertext.size() < kTagSize)
    {
        return error("Noise: transport message is too short");
    }

    if (cipher.nonce == std::numeric_limits<std::uint64_t>::max())
    {
        return error("Noise: transport nonce exhausted");
    }

    const std::size_t plaintext_size = ciphertext.size() - kTagSize;

    std::vector<std::uint8_t> plaintext(plaintext_size);
    std::uint8_t empty_output = 0;

    const auto nonce = make_nonce(cipher.nonce);

    const bool authenticated = crypto_.chacha20poly1305Decrypt(plaintext_size == 0 ? &empty_output : plaintext.data(), ciphertext.data(), plaintext_size,
                                                               ciphertext.data() + plaintext_size, nullptr, 0, nonce.data(), cipher.key.data());

    if (!authenticated)
    {
        return error("Noise: transport authentication failed");
    }

    ++cipher.nonce;
    return plaintext;
}

infra::Result<std::vector<std::uint8_t>> NoiseSession::seal(const std::vector<std::uint8_t>& plaintext)
{
    if (!is_handshake_complete())
    {
        return error("Noise: cannot seal before handshake completion");
    }

    if (plaintext.size() + kTagSize > kMaxTransportMessageSize)
    {
        return error("Noise: transport message is too large");
    }

    return encrypt_transport(plaintext, send_cipher_);
}

infra::Result<std::vector<std::uint8_t>> NoiseSession::open(const std::vector<std::uint8_t>& ciphertext)
{
    if (!is_handshake_complete())
    {
        return error("Noise: cannot open before handshake completion");
    }

    if (ciphertext.size() > kMaxTransportMessageSize)
    {
        return error("Noise: transport message is too large");
    }

    return decrypt_transport(ciphertext, receive_cipher_);
}

} // namespace protocol

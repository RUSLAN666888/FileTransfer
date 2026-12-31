#include "protocol/relay_payloads.h"

#include <cstring>

namespace protocol
{

namespace
{

// --- big-endian helpers ---

void write_u16_be(std::uint8_t* out, std::uint16_t v)
{
    out[0] = static_cast<std::uint8_t>(v >> 8);
    out[1] = static_cast<std::uint8_t>(v);
}

void write_u32_be(std::uint8_t* out, std::uint32_t v)
{
    out[0] = static_cast<std::uint8_t>(v >> 24);
    out[1] = static_cast<std::uint8_t>(v >> 16);
    out[2] = static_cast<std::uint8_t>(v >> 8);
    out[3] = static_cast<std::uint8_t>(v);
}

std::uint16_t read_u16_be(const std::uint8_t* in) { return static_cast<std::uint16_t>((static_cast<std::uint16_t>(in[0]) << 8) | static_cast<std::uint16_t>(in[1])); }

std::uint32_t read_u32_be(const std::uint8_t* in)
{
    return (static_cast<std::uint32_t>(in[0]) << 24) | (static_cast<std::uint32_t>(in[1]) << 16) | (static_cast<std::uint32_t>(in[2]) << 8) | static_cast<std::uint32_t>(in[3]);
}

bool exact_size(const std::vector<std::uint8_t>& p, std::size_t expected) { return p.size() == expected; }

} // namespace

// --- decoders --------------------------------------------------------------

std::optional<RegisterPayload> decode_register(const std::vector<std::uint8_t>& p)
{
    // peer_id(16) || pubkey(32) || nonce(32) || signature(64) = 144
    if (!exact_size(p, 16 + 32 + 32 + 64))
        return std::nullopt;

    RegisterPayload out{};
    std::array<std::uint8_t, 16> pid_raw{};
    std::memcpy(pid_raw.data(), p.data() + 0, 16);
    out.peer_id = domain::PeerId::from_raw(pid_raw);
    std::memcpy(out.pubkey.data(), p.data() + 16, 32);
    std::memcpy(out.nonce.data(), p.data() + 48, 32);
    std::memcpy(out.signature.data(), p.data() + 80, 64);
    return out;
}

std::optional<ErrorPayload> decode_error(const std::vector<std::uint8_t>& p)
{
    // code(u16) || msg_len(u16) || msg(msg_len)
    if (p.size() < 4)
        return std::nullopt;
    const std::uint16_t msg_len = read_u16_be(p.data() + 2);
    if (p.size() != 4u + msg_len)
        return std::nullopt;

    ErrorPayload out{};
    out.code = read_u16_be(p.data());
    out.message.assign(reinterpret_cast<const char*>(p.data() + 4), msg_len);
    return out;
}

std::optional<RendezvousRequestPayload> decode_rendezvous_request(const std::vector<std::uint8_t>& p)
{
    // target_peer_id(16) || session_nonce(32) = 48
    if (!exact_size(p, 16 + 32))
        return std::nullopt;

    RendezvousRequestPayload out{};
    std::array<std::uint8_t, 16> pid_raw{};
    std::memcpy(pid_raw.data(), p.data() + 0, 16);
    out.target_peer_id = domain::PeerId::from_raw(pid_raw);
    std::memcpy(out.session_nonce.data(), p.data() + 16, 32);
    return out;
}

std::optional<RendezvousMatchPayload> decode_rendezvous_match(const std::vector<std::uint8_t>& p)
{
    // from_peer_id(16) || session_nonce(32) = 48
    if (!exact_size(p, 16 + 32))
        return std::nullopt;

    RendezvousMatchPayload out{};
    std::array<std::uint8_t, 16> pid_raw{};
    std::memcpy(pid_raw.data(), p.data() + 0, 16);
    out.from_peer_id = domain::PeerId::from_raw(pid_raw);
    std::memcpy(out.session_nonce.data(), p.data() + 16, 32);
    return out;
}

std::optional<RendezvousAcceptPayload> decode_rendezvous_accept(const std::vector<std::uint8_t>& p)
{
    // session_nonce(32) = 32
    if (!exact_size(p, 32))
        return std::nullopt;

    RendezvousAcceptPayload out{};
    std::memcpy(out.session_nonce.data(), p.data(), 32);
    return out;
}

std::optional<RendezvousRejectPayload> decode_rendezvous_reject(const std::vector<std::uint8_t>& p)
{
    // session_nonce(32) || reason(u16) = 34
    if (!exact_size(p, 32 + 2))
        return std::nullopt;

    RendezvousRejectPayload out{};
    std::memcpy(out.session_nonce.data(), p.data(), 32);
    out.reason = read_u16_be(p.data() + 32);
    return out;
}

std::optional<RendezvousCancelPayload> decode_rendezvous_cancel(const std::vector<std::uint8_t>& p)
{
    // session_nonce(32) = 32
    if (!exact_size(p, 32))
        return std::nullopt;

    RendezvousCancelPayload out{};
    std::memcpy(out.session_nonce.data(), p.data(), 32);
    return out;
}

std::optional<PipeOpenPayload> decode_pipe_open(const std::vector<std::uint8_t>& p)
{
    // pipe_id(u32) = 4
    if (!exact_size(p, 4))
        return std::nullopt;

    PipeOpenPayload out{};
    out.pipe_id = read_u32_be(p.data());
    return out;
}

std::optional<PipeClosePayload> decode_pipe_close(const std::vector<std::uint8_t>& p)
{
    // pipe_id(u32) || reason(u16) = 6
    if (!exact_size(p, 4 + 2))
        return std::nullopt;

    PipeClosePayload out{};
    out.pipe_id = read_u32_be(p.data());
    out.reason = read_u16_be(p.data() + 4);
    return out;
}

std::optional<PipeDataPayload> decode_pipe_data(const std::vector<std::uint8_t>& p)
{
    // pipe_id(u32) || data(len - 4)
    if (p.size() < 4)
        return std::nullopt;

    PipeDataPayload out{};
    out.pipe_id = read_u32_be(p.data());
    out.data.assign(p.begin() + 4, p.end());
    return out;
}

// --- encoders --------------------------------------------------------------

std::vector<std::uint8_t> encode_register_ok() { return {}; }

std::vector<std::uint8_t> encode_error(std::uint16_t code, const std::string& msg)
{
    std::vector<std::uint8_t> out;
    out.resize(4 + msg.size());
    write_u16_be(&out[0], code);
    write_u16_be(&out[2], static_cast<std::uint16_t>(msg.size()));
    std::memcpy(&out[4], msg.data(), msg.size());
    return out;
}

std::vector<std::uint8_t> encode_relay_ping() { return {}; }

std::vector<std::uint8_t> encode_relay_pong() { return {}; }

std::vector<std::uint8_t> encode_rendezvous_match(const domain::PeerId& from, const SessionNonce& nonce)
{
    std::vector<std::uint8_t> out;
    out.resize(16 + 32);
    std::memcpy(&out[0], from.raw().data(), 16);
    std::memcpy(&out[16], nonce.data(), 32);
    return out;
}

std::vector<std::uint8_t> encode_rendezvous_cancel(const SessionNonce& nonce)
{
    std::vector<std::uint8_t> out;
    out.resize(32);
    std::memcpy(&out[0], nonce.data(), 32);
    return out;
}

std::vector<std::uint8_t> encode_pipe_open(std::uint32_t pipe_id)
{
    std::vector<std::uint8_t> out;
    out.resize(4);
    write_u32_be(&out[0], pipe_id);
    return out;
}

std::vector<std::uint8_t> encode_pipe_close(std::uint32_t pipe_id, std::uint16_t reason)
{
    std::vector<std::uint8_t> out;
    out.resize(6);
    write_u32_be(&out[0], pipe_id);
    write_u16_be(&out[4], reason);
    return out;
}

std::vector<std::uint8_t> encode_pipe_data(std::uint32_t pipe_id, const std::vector<std::uint8_t>& data)
{
    std::vector<std::uint8_t> out;
    out.resize(4 + data.size());
    write_u32_be(&out[0], pipe_id);
    std::memcpy(&out[4], data.data(), data.size());
    return out;
}

} // namespace protocol

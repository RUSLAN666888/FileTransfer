#ifndef PROTOCOL_RELAY_PAYLOADS_H
#define PROTOCOL_RELAY_PAYLOADS_H

#include <array>
#include <cstdint>
#include <optional>
#include <vector>

#include "domain/value/peer_id.h"

namespace protocol
{

using SessionNonce = std::array<std::uint8_t, 32>;

struct RegisterPayload
{
    domain::PeerId peer_id;
    std::array<std::uint8_t, 32> pubkey;
    SessionNonce nonce;
    std::array<std::uint8_t, 64> signature;
};

struct ErrorPayload
{
    std::uint16_t code;
    std::string message;
};

struct RendezvousRequestPayload
{
    domain::PeerId target_peer_id;
    SessionNonce session_nonce;
};

struct RendezvousMatchPayload
{
    domain::PeerId from_peer_id;
    SessionNonce session_nonce;
};

struct RendezvousAcceptPayload
{
    SessionNonce session_nonce;
};

struct RendezvousRejectPayload
{
    SessionNonce session_nonce;
    std::uint16_t reason;
};

struct RendezvousCancelPayload
{
    SessionNonce session_nonce;
};

struct PipeOpenPayload
{
    std::uint32_t pipe_id;
};

struct PipeClosePayload
{
    std::uint32_t pipe_id;
    std::uint16_t reason;
};

struct PipeDataPayload
{
    std::uint32_t pipe_id;
    std::vector<std::uint8_t> data;
};

std::optional<RegisterPayload> decode_register(const std::vector<std::uint8_t>& p);
std::optional<RendezvousRequestPayload> decode_rendezvous_request(const std::vector<std::uint8_t>& p);
std::optional<RendezvousAcceptPayload> decode_rendezvous_accept(const std::vector<std::uint8_t>& p);
std::optional<RendezvousRejectPayload> decode_rendezvous_reject(const std::vector<std::uint8_t>& p);
std::optional<RendezvousCancelPayload> decode_rendezvous_cancel(const std::vector<std::uint8_t>& p);
std::optional<PipeDataPayload> decode_pipe_data(const std::vector<std::uint8_t>& p);
std::optional<ErrorPayload> decode_error(const std::vector<std::uint8_t>& p);

// encoders for server -> client
std::vector<std::uint8_t> encode_register_ok();
std::vector<std::uint8_t> encode_error(std::uint16_t code, const std::string& msg);
std::vector<std::uint8_t> encode_relay_ping();
std::vector<std::uint8_t> encode_rendezvous_match(const domain::PeerId& from, const SessionNonce& nonce);
std::vector<std::uint8_t> encode_pipe_open(std::uint32_t pipe_id);
std::vector<std::uint8_t> encode_pipe_close(std::uint32_t pipe_id, std::uint16_t reason);
std::vector<std::uint8_t> encode_pipe_data(std::uint32_t pipe_id, const std::vector<std::uint8_t>& data);

} // namespace protocol

#endif

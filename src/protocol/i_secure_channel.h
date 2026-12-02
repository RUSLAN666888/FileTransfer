#ifndef PROTOCOL_I_SECURE_CHANNEL_H
#define PROTOCOL_I_SECURE_CHANNEL_H

#include <cstdint>
#include <optional>
#include <vector>

#include "domain/value/peer_id.h"
#include "infra/result.h"

namespace protocol
{

class ISecureChannel
{
  public:
    virtual ~ISecureChannel() = default;

    /**
     * @brief Result of processing an incoming handshake message.
     *      * The response is absent when no outgoing handshake message
     * needs to be sent.
     */
    struct HandshakeStep
    {
        std::optional<std::vector<std::uint8_t>> response;
        std::vector<std::uint8_t> payload;
    };

    /**
     * @brief Starts the handshake.
     *      * @param payload Application-defined payload attached to the
     *                first handshake message, if supported.
     * @return Outgoing handshake wire message, or an empty optional
     *         if this role does not initiate the handshake.
     */
    virtual infra::Result<std::vector<std::uint8_t>> start_handshake(const std::vector<std::uint8_t>& payload = {}) = 0;

    /**
     * @brief Processes an incoming handshake wire message.
     *      * @param wire Incoming handshake message.
     * @return Optional response to send and the payload received
     *         in this handshake message.
     */
    virtual infra::Result<HandshakeStep> process_handshake_message(const std::vector<std::uint8_t>& wire) = 0;

    /// @brief Returns true once the cryptographic handshake is complete.
    virtual bool is_handshake_complete() const = 0;

    /**
     * @brief Returns the authenticated remote peer, if available.
     *      * The value is absent until the implementation has established
     * the remote application identity.
     */
    virtual std::optional<domain::PeerId> remote_peer() const = 0;

    /**
     * @brief Encrypts raw application data.
     * @return Encrypted data or an error if the handshake is not complete
     *         or encryption fails.
     */
    virtual infra::Result<std::vector<std::uint8_t>> seal(const std::vector<std::uint8_t>& plaintext) = 0;

    /**
     * @brief Decrypts raw application data.
     * @return Decrypted data or an error if the handshake is not complete
     *         or decryption fails.
     */
    virtual infra::Result<std::vector<std::uint8_t>> open(const std::vector<std::uint8_t>& ciphertext) = 0;
};

} // namespace protocol

#endif

#ifndef PROTOCOL_NOISE_SESSION_H
#define PROTOCOL_NOISE_SESSION_H

#include <array>
#include <cstdint>
#include <optional>
#include <vector>

#include "domain/value/peer_id.h"
#include "infra/crypto/i_crypto.h"
#include "infra/crypto/keypair.h"
#include "infra/result.h"
#include "protocol/i_secure_channel.h"

namespace protocol
{

/**
 * @brief Secure communication session implementing Noise XX.
 *
 * @details
 * Uses the Noise_XX_25519_ChaChaPoly_SHA256 handshake pattern:
 *
 *   -> e
 *   <- e, ee, s, es
 *   -> s, se
 *
 * The initiator may attach an application-defined payload to the first
 * handshake message. This payload is transmitted in plaintext and is
 * not authenticated until the handshake completes.
 *
 * After a successful handshake, the session derives independent
 * sending and receiving transport cipher states.
 *
 * NoiseSession is responsible only for cryptographic handshake and
 * transport encryption. Connection approval and user confirmation
 * belong to higher application layers.
 */
class NoiseSession final : public ISecureChannel
{
  public:
    enum class Role
    {
        Initiator,
        Responder
    };

    /// @brief Noise symmetric key size (32 bytes).
    using Key = std::array<std::uint8_t, 32>;

    /**
     * @brief Constructs a Noise XX session.
     *      * @param role Local handshake role.
     * @param local_static Long-lived local X25519 static keypair.
     * @param crypto Cryptographic primitives implementation.
     * @param prologue Optional application-specific handshake context.
     *      * @details
     * Both peers must use the same prologue. It is mixed into the
     * handshake hash and binds the handshake to the application context.
     */
    NoiseSession(Role role, const infra::X25519Keypair& local_static, infra::ICrypto& crypto, const std::vector<std::uint8_t>& prologue = {});

    /**
     * @brief Starts the handshake as the initiator.
     *      * @param payload Optional application payload attached to message 1.
     * @return First outgoing Noise handshake message.
     *      * @details
     * Generates a fresh ephemeral X25519 keypair and constructs:
     *      *   -> e, payload
     *      * The payload is sent in plaintext. It becomes authenticated by
     * the completed handshake transcript, but must not be trusted
     * before the handshake completes.
     *      * This method can only be called once and only by the initiator.
     */
    infra::Result<std::vector<std::uint8_t>> start_handshake(const std::vector<std::uint8_t>& payload = {}) override;

    /**
     * @brief Processes an incoming Noise handshake message.
     *      * @param wire Complete incoming Noise handshake message.
     * @return Handshake processing result:
     *         - response contains an outgoing message when one is required;
     *         - response is std::nullopt when no response is required;
     *         - payload contains the application payload received in the
     *           processed handshake message.
     *      * @details
     * Expected message depends on the local role and current state:
     *      *   Responder: message 1 -> produces message 2.
     *   Initiator: message 2 -> produces message 3.
     *   Responder: message 3 -> completes the handshake.
     *      * Invalid message order, malformed messages, and authentication
     * failures terminate the handshake.
     */
    infra::Result<HandshakeStep> process_handshake_message(const std::vector<std::uint8_t>& wire) override;

    /** Processes a message and attaches payload to its generated response. */
    infra::Result<HandshakeStep> process_handshake_message(const std::vector<std::uint8_t>& wire, const std::vector<std::uint8_t>& response_payload);

    /**
     * @brief Checks whether the Noise handshake has completed.
     *      * @return true if transport cipher states have been derived.
     *      * @details
     * seal() and open() are only available after successful completion.
     */
    bool is_handshake_complete() const override;

    /**
     * @brief Returns the remote application identity, if established.
     *      * @return Remote PeerId, or std::nullopt if it is not available.
     *      * @details
     * Noise XX authenticates an X25519 static key. PeerId in this
     * application is derived from a separate Ed25519 public key.
     * Therefore, an application-level mechanism must bind these keys
     * before a PeerId can be returned.
     */
    std::optional<domain::PeerId> remote_peer() const override;

    /**
     * @brief Encrypts a raw application data.
     *      * @param plaintext Plain application data.
     * @return Encoded wire message containing the Noise ciphertext.
     */
    infra::Result<std::vector<std::uint8_t>> seal(const std::vector<std::uint8_t>& plaintext) override;

    /**
     * @brief Decrypts an incoming application data
     *      * @param wire Encoded wire message.
     * @return Authenticated and decrypted application data.
     *      * @details
     * Extracts the Noise ciphertext, authenticates and decrypts it.
     *      * The receiving nonce is incremented only after successful
     * authentication.
     */
    infra::Result<std::vector<std::uint8_t>> open(const std::vector<std::uint8_t>& ciphertext) override;

    /**
     * @brief Returns the authenticated remote Noise static key.
     *      * @return Remote X25519 public key, or std::nullopt if it has
     *         not yet been authenticated.
     *      * @details
     * The key becomes available after successful decryption of the
     * corresponding encrypted static-key field in the handshake.
     *      * This is an X25519 key, not an Ed25519 identity key.
     */
    std::optional<Key> remote_static_key() const;

  private:
    /**
     * @brief Internal handshake lifecycle states.
     *      * Fresh:
     *   No handshake messages have been sent or processed.
     *      * WaitMessage2:
     *   Initiator sent message 1 and waits for message 2.
     *      * WaitMessage3:
     *   Responder processed message 1 and sent message 2.
     *      * Complete:
     *   Handshake succeeded and transport keys are available.
     *      * Failed:
     *   Handshake failed. The session cannot be reused.
     */
    enum class State
    {
        Fresh,
        WaitMessage2,
        WaitMessage3,
        Complete,
        Failed
    };

    /**
     * @brief Noise CipherState.
     *      * @details
     * Stores an optional encryption key and its nonce counter.
     * A CipherState without a key passes data through unchanged
     * during the handshake.
     *      * Each transport direction has its own independent instance.
     */
    struct CipherState
    {
        bool has_key = false;
        Key key{};
        std::uint64_t nonce = 0;
    };

    /**
     * @brief Mixes a DH result into the Noise chaining key.
     *      * @details
     * Applies HKDF using the current chaining key as salt and the
     * DH output as input key material.
     *      * Updates both the chaining key and handshake cipher key.
     */
    infra::Result<void> mix_key(const Key& input);

    /**
     * @brief Mixes data into the handshake transcript hash.
     *      * @details
     * Computes HASH(handshake_hash || data).
     */
    void mix_hash(const std::uint8_t* data, std::size_t size);

    /**
     * @brief Encrypts a handshake field and mixes it into the transcript.
     *      * @details
     * If no handshake key exists, returns plaintext unchanged and
     * mixes it into the transcript hash.
     *      * Otherwise encrypts with ChaCha20-Poly1305 using the current
     * handshake hash as associated data.
     */
    infra::Result<std::vector<std::uint8_t>> encrypt_and_hash(const std::vector<std::uint8_t>& plaintext);

    /**
     * @brief Decrypts a handshake field and mixes it into the transcript.
     *      * @details
     * If no handshake key exists, treats the input as plaintext.
     * Otherwise verifies and decrypts the AEAD ciphertext.
     *      * Authentication failure is returned as an error.
     */
    infra::Result<std::vector<std::uint8_t>> decrypt_and_hash(const std::uint8_t* ciphertext, std::size_t size);

    /**
     * @brief Performs X25519 Diffie-Hellman.
     *      * @param private_key Local private key.
     * @param public_key Remote public key.
     * @return Shared secret, or an error for an invalid DH result.
     *      * @details
     * Rejects an all-zero shared secret, which indicates an invalid
     * low-order public key.
     */
    infra::Result<Key> dh(const Key& private_key, const Key& public_key);

    /**
     * @brief Derives the two transport cipher keys.
     *      * @details
     * Implements Noise Split() after the final handshake message.
     * The two output keys are assigned to sending and receiving
     * directions according to the local role.
     */
    infra::Result<void> split();

    /**
     * @brief Encrypts a transport plaintext using the given cipher state.
     *      * @details
     * Uses ChaCha20-Poly1305 with no associated data.
     * Appends the 16-byte authentication tag to the ciphertext.
     */
    infra::Result<std::vector<std::uint8_t>> encrypt_transport(const std::vector<std::uint8_t>& plaintext, CipherState& cipher);

    /**
     * @brief Decrypts and authenticates a transport ciphertext.
     *      * @details
     * Expects ciphertext followed by the 16-byte authentication tag.
     * The nonce counter advances only after successful authentication.
     */
    infra::Result<std::vector<std::uint8_t>> decrypt_transport(const std::vector<std::uint8_t>& ciphertext, CipherState& cipher);

    /**
     * @brief Constructs a Noise AEAD nonce from its counter.
     *      * @details
     * Noise nonce format:
     *      *   [0, 0, 0, 0] || LE64(counter)
     *      * The nonce is never transmitted over the wire.
     */
    static std::array<std::uint8_t, 12> make_nonce(std::uint64_t counter);

    /**
     * @brief Creates an infrastructure error from a message.
     */
    static infra::Error error(const char* message);

    // Local handshake role.
    Role role_;

    // Current handshake lifecycle state.
    State state_ = State::Fresh;

    // Long-lived local X25519 static keypair.
    infra::X25519Keypair local_static_;

    // Cryptographic primitive provider.
    infra::ICrypto& crypto_;

    // Noise chaining key, updated by MixKey().
    Key chaining_key_{};

    // Noise handshake transcript hash, updated by MixHash().
    Key handshake_hash_{};

    // Cipher state used for encrypted handshake fields.
    CipherState handshake_cipher_;

    // Independent transport cipher state for outgoing messages.
    CipherState send_cipher_;

    // Independent transport cipher state for incoming messages.
    CipherState receive_cipher_;

    // Local ephemeral X25519 keypair generated for this handshake.
    std::optional<infra::X25519Keypair> local_ephemeral_;

    // Remote ephemeral X25519 public key received in message 1 or 2.
    std::optional<Key> remote_ephemeral_;

    // Remote static X25519 public key authenticated during the handshake.
    std::optional<Key> remote_static_;
};

} // namespace protocol

#endif

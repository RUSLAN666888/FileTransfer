#ifndef INFRA_CRYPTO_I_CRYPTO_H
#define INFRA_CRYPTO_I_CRYPTO_H

#include <cstddef>
#include <cstdint>

namespace infra
{

/**
 * @brief Cryptographic primitives used by the application.
 *
 * @details
 * Thin wrapper over a crypto library (libsodium in `SodiumCrypto`).
 * No state, no policy — only primitives. Higher-level protocols
 * (Noise handshake) are built on top of these.
 */
class ICrypto
{
  public:
    static constexpr std::size_t kSha256Bytes = 32;

    static constexpr std::size_t kEd25519PublicKeyBytes = 32;
    static constexpr std::size_t kEd25519PrivateKeyBytes = 64; // seed || pk
    static constexpr std::size_t kEd25519SeedBytes = 32;
    static constexpr std::size_t kEd25519SignatureBytes = 64;

    static constexpr std::size_t kAeadKeyBytes = 32;   // crypto_aead_xchacha20poly1305_ietf_KEYBYTES
    static constexpr std::size_t kAeadNonceBytes = 24; // crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
    static constexpr std::size_t kAeadTagBytes = 16;   // crypto_aead_xchacha20poly1305_ietf_ABYTES

    // ---- X25519 (Noise DHLEN = 32) ----
    static constexpr std::size_t kX25519Bytes = 32;

    // ---- HMAC-SHA256 (HASHLEN = 32) ----
    static constexpr std::size_t kHmacSha256Bytes = 32;

    // ---- HKDF-SHA256: up to 3 outputs of 32 bytes ----
    static constexpr std::size_t kHkdfMaxOutputs = 3;

    // ---- ChaCha20-Poly1305 (IETF, 12-byte nonce) ----
    static constexpr std::size_t kChaChaPolyKeyBytes = 32;
    static constexpr std::size_t kChaChaPolyNonceBytes = 12;
    static constexpr std::size_t kChaChaPolyTagBytes = 16;

    virtual ~ICrypto() = default;

    /// @brief Computes SHA-256 over `in[0..n)`.
    /// @param out 32-byte output buffer.
    virtual void sha256(std::uint8_t* out, const std::uint8_t* in, std::size_t n) = 0;

    /// @brief Generates a fresh Ed25519 keypair.
    /// @param pub 32-byte output for the public key.
    /// @param priv 64-byte output for the secret key (seed ‖ pk).
    virtual void ed25519Keypair(std::uint8_t* pub, std::uint8_t* priv) = 0;

    /// @brief Signs `msg[0..msgLen)` with `priv`, writes 64 bytes to `sig`.
    virtual void ed25519Sign(std::uint8_t* sig, const std::uint8_t* msg, std::size_t msgLen, const std::uint8_t* priv) = 0;

    /// @brief Verifies `sig` over `msg[0..msgLen)` against `pub`.
    /// @return true if the signature is valid, false otherwise.
    virtual bool ed25519Verify(const std::uint8_t* sig, const std::uint8_t* msg, std::size_t msgLen, const std::uint8_t* pub) = 0;

    /// @brief Encrypts `plaintext` with XChaCha20-Poly1305 (detached tag).
    /// @param ciphertext Output, must hold `plaintextLen` bytes.
    /// @param tag Output, 16 bytes.
    /// @param aad Additional authenticated data (may be nullptr if aadLen == 0).
    virtual void aeadEncrypt(std::uint8_t* ciphertext, std::uint8_t* tag, const std::uint8_t* plaintext, std::size_t plaintextLen, const std::uint8_t* aad, std::size_t aadLen,
                             const std::uint8_t* nonce, const std::uint8_t* key) = 0;

    /// @brief Decrypts and verifies a detached XChaCha20-Poly1305 ciphertext.
    /// @return true if authentication succeeds and `plaintext` is written; false otherwise.
    virtual bool aeadDecrypt(std::uint8_t* plaintext, const std::uint8_t* ciphertext, std::size_t ciphertextLen, const std::uint8_t* tag, const std::uint8_t* aad,
                             std::size_t aadLen, const std::uint8_t* nonce, const std::uint8_t* key) = 0;

    // ---- X25519 ----

    /// @brief Generates a fresh Curve25519 keypair.
    /// @param pub 32-byte output.
    /// @param priv 32-byte output (scalar).
    virtual void x25519Keypair(std::uint8_t* pub, std::uint8_t* priv) = 0;

    /// @brief X25519 DH: out = private_key * public_key.
    /// @param out 32-byte output. On an invalid public key (low order /
    ///            all-zeros result) the output is all zeros, per Noise §12.1.
    /// @note The spec discourages erroring here; callers that care must
    ///       check for an all-zeros output themselves.
    virtual void x25519(std::uint8_t* out, const std::uint8_t* private_key, const std::uint8_t* public_key) = 0;

    // ---- HMAC-SHA256 ----

    /// @param out 32-byte output.
    /// @param key HMAC key (any length).
    /// @param data Input data (any length).
    virtual void hmacSha256(std::uint8_t* out, const std::uint8_t* key, std::size_t keyLen, const std::uint8_t* data, std::size_t dataLen) = 0;

    // ---- HKDF-SHA256 (RFC 5869, zero-length info) ----

    /// @brief HKDF-SHA256 with an empty info string.
    /// @param out         Output buffer, `num_outputs * 32` bytes.
    /// @param salt        Chaining key (32 bytes) or nullptr with saltLen == 0.
    /// @param ikm         Input key material (0, 32, or DHLEN bytes).
    /// @param num_outputs 2 or 3.
    virtual void hkdfSha256(std::uint8_t* out, const std::uint8_t* salt, std::size_t saltLen, const std::uint8_t* ikm, std::size_t ikmLen, std::size_t num_outputs) = 0;

    // ---- ChaCha20-Poly1305 (IETF) ----

    /// @brief AEAD_CHACHA20_POLY1305 (RFC 7539), detached tag.
    /// @param ciphertext Output, `plaintextLen` bytes.
    /// @param tag        Output, 16 bytes.
    /// @param nonce      12 bytes. Noise forms it as
    ///                   `[0,0,0,0][LE64(n)]` — that rule lives in NoiseSession.
    /// @param key        32 bytes.
    virtual void chacha20poly1305Encrypt(std::uint8_t* ciphertext, std::uint8_t* tag, const std::uint8_t* plaintext, std::size_t plaintextLen, const std::uint8_t* aad,
                                         std::size_t aadLen, const std::uint8_t* nonce, const std::uint8_t* key) = 0;

    // @brief Decrypts + verifies a detached ChaCha20-Poly1305 ciphertext.
    /// @return true on success; false on any auth failure. Never throws.
    virtual bool chacha20poly1305Decrypt(std::uint8_t* plaintext, const std::uint8_t* ciphertext, std::size_t ciphertextLen, const std::uint8_t* tag, const std::uint8_t* aad,
                                         std::size_t aadLen, const std::uint8_t* nonce, const std::uint8_t* key) = 0;
};

} // namespace infra

#endif

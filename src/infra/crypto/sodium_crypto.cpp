#include "infra/crypto/sodium_crypto.h"
#include <cstring>
#include <sodium.h>
#include <stdexcept>

namespace infra
{

SodiumCrypto::SodiumCrypto()
{
    if (sodium_init() < 0)
    {
        throw std::runtime_error("sodium_init() failed");
    }
}

void SodiumCrypto::sha256(std::uint8_t* out, const std::uint8_t* in, std::size_t n) { crypto_hash_sha256(out, in, n); }

void SodiumCrypto::ed25519Keypair(std::uint8_t* pub, std::uint8_t* priv) { crypto_sign_keypair(pub, priv); }

void SodiumCrypto::ed25519Sign(std::uint8_t* sig, const std::uint8_t* msg, std::size_t msgLen, const std::uint8_t* priv) { crypto_sign_detached(sig, NULL, msg, msgLen, priv); }

bool SodiumCrypto::ed25519Verify(const std::uint8_t* sig, const std::uint8_t* msg, std::size_t msgLen, const std::uint8_t* pub)
{
    return crypto_sign_verify_detached(sig, msg, msgLen, pub) == 0;
}

void SodiumCrypto::aeadEncrypt(std::uint8_t* ciphertext, std::uint8_t* tag, const std::uint8_t* plaintext, std::size_t plaintextLen, const std::uint8_t* aad, std::size_t aadLen,
                               const std::uint8_t* nonce, const std::uint8_t* key)
{

    if (crypto_aead_xchacha20poly1305_ietf_encrypt_detached(ciphertext, tag, /*maclen_p=*/nullptr, plaintext, plaintextLen, aad, aadLen, /*nsec=*/nullptr, nonce, key) != 0)
    {
        // Only reachable if libsodium rejects the arguments (e.g. null
        // pointers with non-zero lengths). That is a caller bug, not a
        // runtime condition — surface it loudly rather than silently
        // producing a frame that fails to authenticate on the peer.
        throw std::runtime_error("AEAD detached encryption failed");
    }
}

bool SodiumCrypto::aeadDecrypt(std::uint8_t* plaintext, const std::uint8_t* ciphertext, std::size_t ciphertextLen, const std::uint8_t* tag, const std::uint8_t* aad,
                               std::size_t aadLen, const std::uint8_t* nonce, const std::uint8_t* key)
{
    // crypto_aead_*_decrypt_detached returns 0 on success, -1 on any
    // authentication failure (tampered ciphertext, wrong tag, wrong key,
    // wrong nonce, wrong AAD). Map both non-zero results to `false`.
    return crypto_aead_xchacha20poly1305_ietf_decrypt_detached(plaintext, /*nsec=*/nullptr, ciphertext, ciphertextLen, tag, aad, aadLen, nonce, key) == 0;
}

void SodiumCrypto::x25519Keypair(std::uint8_t* pub, std::uint8_t* priv)
{
    // crypto_box_keypair works for X25519 (Curve25519 scalarmult).
    if (crypto_box_keypair(pub, priv) != 0)
    {
        throw std::runtime_error("x25519 keypair generation failed");
    }
}

void SodiumCrypto::x25519(std::uint8_t* out, const std::uint8_t* private_key, const std::uint8_t* public_key)
{
    if (crypto_scalarmult(out, private_key, public_key) != 0)
    {
        // Invalid public key (low order). Per Noise §12.1, produce
        // all-zeros instead of erroring; callers may check for it.
        sodium_memzero(out, ICrypto::kX25519Bytes);
    }
}

void SodiumCrypto::hmacSha256(std::uint8_t* out, const std::uint8_t* key, std::size_t keyLen, const std::uint8_t* data, std::size_t dataLen)
{
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, key, keyLen);
    crypto_auth_hmacsha256_update(&st, data, dataLen);
    crypto_auth_hmacsha256_final(&st, out);
}

void SodiumCrypto::hkdfSha256(std::uint8_t* out, const std::uint8_t* salt, std::size_t saltLen, const std::uint8_t* ikm, std::size_t ikmLen, std::size_t num_outputs)
{
    if (num_outputs < 2 || num_outputs > ICrypto::kHkdfMaxOutputs)
    {
        throw std::runtime_error("hkdfSha256: num_outputs must be 2 or 3");
    }

    // RFC 5869: extract + expand. libsodium has no public HKDF API,
    // so do it on top of hmacSha256.
    std::uint8_t temp_key[32];
    hmacSha256(temp_key, salt, saltLen, ikm, ikmLen);

    // output1 = HMAC(temp_key, 0x01)
    std::uint8_t buf[32 + 1];
    buf[0] = 0x01;
    hmacSha256(out, temp_key, 32, buf, 1);

    if (num_outputs >= 2)
    {
        std::memcpy(buf, out, 32);
        buf[32] = 0x02;
        hmacSha256(out + 32, temp_key, 32, buf, 33);
    }
    if (num_outputs >= 3)
    {
        std::memcpy(buf, out + 32, 32);
        buf[32] = 0x03;
        hmacSha256(out + 64, temp_key, 32, buf, 33);
    }
}

void SodiumCrypto::chacha20poly1305Encrypt(std::uint8_t* ciphertext, std::uint8_t* tag, const std::uint8_t* plaintext, std::size_t plaintextLen, const std::uint8_t* aad,
                                           std::size_t aadLen, const std::uint8_t* nonce, const std::uint8_t* key)
{
    if (crypto_aead_chacha20poly1305_ietf_encrypt_detached(ciphertext, tag, /*maclen_p=*/nullptr, plaintext, plaintextLen, aad, aadLen,
                                                           /*nsec=*/nullptr, nonce, key) != 0)
    {
        throw std::runtime_error("ChaCha20-Poly1305 detached encryption failed");
    }
}

bool SodiumCrypto::chacha20poly1305Decrypt(std::uint8_t* plaintext, const std::uint8_t* ciphertext, std::size_t ciphertextLen, const std::uint8_t* tag, const std::uint8_t* aad,
                                           std::size_t aadLen, const std::uint8_t* nonce, const std::uint8_t* key)
{
    return crypto_aead_chacha20poly1305_ietf_decrypt_detached(plaintext, /*nsec=*/nullptr, ciphertext, ciphertextLen, tag, aad, aadLen, nonce, key) == 0;
}

} // namespace infra

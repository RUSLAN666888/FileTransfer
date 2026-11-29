#ifndef INFRA_KEY_STORE_FILE_KEYSTORE_H
#define INFRA_KEY_STORE_FILE_KEYSTORE_H

#include "infra/keystore/i_keystore.h"

namespace infra
{

class ICrypto;
class IFileSystem;

// @brief File-based `IKeystore`.
///
/// Two independent files, written atomically (`.tmp` + rename):
///  - identity file: Ed25519 keypair, 96 bytes (pub ‖ priv);
///  - noise file:    X25519 keypair, 64 bytes (pub ‖ priv).
///
/// No header, no version byte: the exact file size is the only
/// format check. A format change would be caught by the size check.
class FileKeystore final : public IKeystore
{
  public:
    FileKeystore(IFileSystem& fs, ICrypto& crypto, std::string identity_path, std::string noise_path);

    Result<Keypair> load_or_create_identity() override;
    Result<void> store_identity(const Keypair& kp) override;

    Result<X25519Keypair> load_or_create_noise_static() override;
    Result<void> store_noise_static(const X25519Keypair& kp) override;

  private:
    IFileSystem& fs_;
    ICrypto& crypto_;
    std::string identity_path_;
    std::string noise_path_;
};

} // namespace infra

#endif

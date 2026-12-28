#include "transport/tls/tls_context.h"

#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

#include <asio/ssl.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace transport
{
namespace
{

std::string openssl_error(const std::string& prefix)
{
    // OpenSSL's error queue is thread-local. The Asio error queue is not
    // exposed here, so provide a useful high-level diagnostic.
    return prefix;
}

struct PkeyDeleter
{
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct PkeyCtxDeleter
{
    void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
struct X509Deleter
{
    void operator()(X509* p) const noexcept { X509_free(p); }
};

} // namespace

TlsContext::TlsContext(asio::ssl::context::method method) : context_(method) {}

infra::Result<void> TlsContext::configure_tls13()
{
    SSL_CTX* ctx = context_.native_handle();
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 || SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1)
    {
        return infra::Error{"Failed to restrict TLS to TLS 1.3"};
    }

    context_.set_options(asio::ssl::context::default_workarounds | asio::ssl::context::no_compression);

    return {};
}

infra::Result<TlsContext::Ptr> TlsContext::create_client()
{
    auto result = Ptr(new TlsContext(asio::ssl::context::tls_client));
    auto configured = result->configure_tls13();
    if (!configured)
    {
        return infra::Error{configured.error().message};
    }

    // Self-signed server certificates cannot be validated through the public
    // CA store. The caller MUST compare the post-handshake SPKI fingerprint
    // against a stored pin or obtain explicit user approval before sending
    // application data.
    result->context_.set_verify_mode(asio::ssl::verify_none);
    return result;
}

infra::Result<TlsContext::Ptr> TlsContext::create_server(const std::string& certificate_chain_file, const std::string& private_key_file)
{
    auto result = Ptr(new TlsContext(asio::ssl::context::tls_server));
    auto configured = result->configure_tls13();
    if (!configured)
    {
        return infra::Error{configured.error().message};
    }

    try
    {
        result->context_.use_certificate_chain_file(certificate_chain_file);
        result->context_.use_private_key_file(private_key_file, asio::ssl::context::pem);
    }
    catch (const std::exception& e)
    {
        return infra::Error{std::string{"Failed to load TLS certificate/key: "} + e.what()};
    }

    if (SSL_CTX_check_private_key(result->context_.native_handle()) != 1)
    {
        return infra::Error{"TLS certificate and private key do not match"};
    }

    return result;
}

infra::Result<void> TlsContext::generate_self_signed_certificate(const std::string& certificate_file, const std::string& private_key_file, const std::string& common_name,
                                                                 int validity_days)
{
    namespace fs = std::filesystem;

    if (certificate_file.empty() || private_key_file.empty() || common_name.empty() || validity_days <= 0)
    {
        return infra::Error{"Invalid self-signed certificate parameters"};
    }

    std::error_code ec;
    const bool cert_exists = fs::exists(certificate_file, ec);
    if (ec)
        return infra::Error{"Cannot inspect certificate path: " + ec.message()};
    const bool key_exists = fs::exists(private_key_file, ec);
    if (ec)
        return infra::Error{"Cannot inspect private-key path: " + ec.message()};

    if (cert_exists || key_exists)
    {
        return infra::Error{"Certificate or private key already exists; refusing to overwrite"};
    }

    std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter> key_ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    if (!key_ctx || EVP_PKEY_keygen_init(key_ctx.get()) <= 0 || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(key_ctx.get(), NID_X9_62_prime256v1) <= 0)
    {
        return infra::Error{"Failed to initialize P-256 key generation"};
    }

    EVP_PKEY* raw_key = nullptr;
    if (EVP_PKEY_keygen(key_ctx.get(), &raw_key) <= 0 || !raw_key)
    {
        return infra::Error{"Failed to generate TLS private key"};
    }
    std::unique_ptr<EVP_PKEY, PkeyDeleter> key(raw_key);

    std::unique_ptr<X509, X509Deleter> cert(X509_new());
    if (!cert)
        return infra::Error{"Failed to allocate X509 certificate"};

    if (X509_set_version(cert.get(), 2) != 1 || ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) != 1 || !X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0) ||
        !X509_gmtime_adj(X509_getm_notAfter(cert.get()), 60L * 60L * 24L * validity_days) || X509_set_pubkey(cert.get(), key.get()) != 1)
    {
        return infra::Error{"Failed to initialize self-signed certificate"};
    }

    X509_NAME* subject = X509_get_subject_name(cert.get());
    if (!subject || X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_UTF8, reinterpret_cast<const unsigned char*>(common_name.c_str()), -1, -1, 0) != 1 ||
        X509_set_issuer_name(cert.get(), subject) != 1)
    {
        return infra::Error{"Failed to set self-signed certificate subject"};
    }

    // Mark the certificate as a CA-capable self-signed endpoint certificate.
    X509_EXTENSION* basic = X509V3_EXT_conf_nid(nullptr, nullptr, NID_basic_constraints, const_cast<char*>("critical,CA:TRUE"));
    if (!basic)
        return infra::Error{"Failed to create certificate basicConstraints"};
    X509_add_ext(cert.get(), basic, -1);
    X509_EXTENSION_free(basic);

    if (X509_sign(cert.get(), key.get(), EVP_sha256()) <= 0)
    {
        return infra::Error{"Failed to sign self-signed certificate"};
    }

    const fs::path cert_path(certificate_file);
    const fs::path key_path(private_key_file);
    if (!cert_path.parent_path().empty())
        fs::create_directories(cert_path.parent_path(), ec);
    if (ec)
        return infra::Error{"Cannot create certificate directory: " + ec.message()};
    if (!key_path.parent_path().empty())
        fs::create_directories(key_path.parent_path(), ec);
    if (ec)
        return infra::Error{"Cannot create private-key directory: " + ec.message()};

    // --- НАЧАЛО ЗАМЕНЁННОГО БЛОКА ---
    auto write_pem_to_file = [](const fs::path& path, auto&& writer_fn) -> bool
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), &BIO_free);
        if (!bio || !writer_fn(bio.get()))
            return false;

        char* data = nullptr;
        const long len = BIO_get_mem_data(bio.get(), &data);
        if (len <= 0 || !data)
            return false;

        std::ofstream out(path, std::ios::binary);
        if (!out)
            return false;

        out.write(data, len);
        out.close();
        return out.good();
    };

    const bool key_written = write_pem_to_file(key_path, [&](BIO* bio) { return PEM_write_bio_PrivateKey(bio, key.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1; });

    if (!key_written)
    {
        fs::remove(key_path, ec);
        return infra::Error{"Failed to write TLS private key"};
    }

#ifndef _WIN32
    fs::permissions(key_path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
#endif

    const bool cert_written = write_pem_to_file(cert_path, [&](BIO* bio) { return PEM_write_bio_X509(bio, cert.get()) == 1; });

    if (!cert_written)
    {
        fs::remove(cert_path, ec);
        fs::remove(key_path, ec);
        return infra::Error{"Failed to write TLS certificate"};
    }

    return {};
    // --- КОНЕЦ ЗАМЕНЁННОГО БЛОКА ---
}

} // namespace transport

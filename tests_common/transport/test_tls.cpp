#include <gtest/gtest.h>

#include "transport/endpoint.h"
#include "transport/tls/tls_connector.h"
#include "transport/tls/tls_context.h"
#include "transport/tls/tls_listener.h"
#include "transport/tls/tls_transport.h"

#include <asio/io_context.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace
{

using namespace std::chrono_literals;

using transport::ITransport;
using transport::TlsConnector;
using transport::TlsContext;
using transport::TlsListener;
using transport::TlsTransport;

class TemporaryDirectory
{
  public:
    TemporaryDirectory()
    {
        const auto id = std::chrono::steady_clock::now().time_since_epoch().count();

        path_ = std::filesystem::temp_directory_path() / ("ft_tls_test_" + std::to_string(id));

        std::filesystem::create_directories(path_);
    }

    ~TemporaryDirectory()
    {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

    const std::filesystem::path& path() const noexcept { return path_; }

  private:
    std::filesystem::path path_;
};

std::array<std::uint8_t, 4> loopback_address() { return {127, 0, 0, 1}; }

transport::Endpoint make_loopback_endpoint(std::uint16_t port)
{
    auto result = transport::Endpoint::from_ipv4(loopback_address(), port);

    if (!result)
    {
        throw std::runtime_error("Failed to create loopback endpoint: " + result.error().message);
    }

    return result.value();
}

TlsTransport::SpkiFingerprint calculate_certificate_fingerprint(const std::filesystem::path& certificate_path)
{
    std::ifstream file(certificate_path, std::ios::binary);

    if (!file)
        throw std::runtime_error("Cannot open certificate file");

    std::string pem_data(std::istreambuf_iterator<char>{file}, std::istreambuf_iterator<char>{});

    if (file.bad() || pem_data.empty() || pem_data.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
    {
        throw std::runtime_error("Cannot read certificate file");
    }

    BIO* bio = BIO_new_mem_buf(pem_data.data(), static_cast<int>(pem_data.size()));

    if (!bio)
        throw std::runtime_error("Cannot allocate memory BIO");

    X509* certificate = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);

    BIO_free(bio);

    if (!certificate)
        throw std::runtime_error("Cannot read PEM certificate");

    EVP_PKEY* public_key = X509_get_pubkey(certificate);
    X509_free(certificate);

    if (!public_key)
        throw std::runtime_error("Certificate has no public key");

    const int encoded_size = i2d_PUBKEY(public_key, nullptr);

    if (encoded_size <= 0)
    {
        EVP_PKEY_free(public_key);
        throw std::runtime_error("Cannot encode certificate SPKI");
    }

    std::vector<unsigned char> encoded(static_cast<std::size_t>(encoded_size));

    unsigned char* cursor = encoded.data();

    if (i2d_PUBKEY(public_key, &cursor) != encoded_size)
    {
        EVP_PKEY_free(public_key);
        throw std::runtime_error("Cannot encode certificate SPKI");
    }

    EVP_PKEY_free(public_key);

    TlsTransport::SpkiFingerprint fingerprint{};
    unsigned int digest_size = 0;

    if (EVP_Digest(encoded.data(), encoded.size(), fingerprint.data(), &digest_size, EVP_sha256(), nullptr) != 1)
    {
        throw std::runtime_error("Cannot calculate SPKI SHA-256");
    }

    if (digest_size != fingerprint.size())
        throw std::runtime_error("Unexpected SPKI fingerprint size");

    return fingerprint;
}

class TlsTransportTest : public ::testing::Test
{
  protected:
    using AcceptResult = infra::Result<std::unique_ptr<ITransport>>;

    using ConnectResult = infra::Result<std::unique_ptr<TlsTransport>>;

    using ReadResult = infra::Result<transport::ReadResult>;

    using WriteResult = infra::Result<std::size_t>;

    void SetUp() override
    {
        certificate_path_ = temp_dir_.path() / "server-cert.pem";
        private_key_path_ = temp_dir_.path() / "server-key.pem";

        auto generation_result = TlsContext::generate_self_signed_certificate(certificate_path_.string(), private_key_path_.string(), "localhost");

        ASSERT_TRUE(generation_result) << generation_result.error().message;

        auto server_context_result = TlsContext::create_server(certificate_path_.string(), private_key_path_.string());

        ASSERT_TRUE(server_context_result) << server_context_result.error().message;

        server_context_ = server_context_result.value();

        auto client_context_result = TlsContext::create_client();

        ASSERT_TRUE(client_context_result) << client_context_result.error().message;

        client_context_ = client_context_result.value();

        listener_ = std::make_unique<TlsListener>(io_, server_context_);

        auto open_result = listener_->open(make_loopback_endpoint(0));

        ASSERT_TRUE(open_result) << open_result.error().message;

        local_endpoint_ = open_result.value();

        connector_ = std::make_unique<TlsConnector>(io_, client_context_);
    }

    void TearDown() override
    {
        // Close transports while their owning objects are still alive.
        if (client_transport_)
            client_transport_->close();

        if (server_transport_)
            server_transport_->close();

        if (listener_)
            listener_->close();

        // Give queued completion handlers an opportunity to execute.
        io_.restart();
        io_.run_for(1s);

        client_transport_.reset();
        server_transport_.reset();

        connector_.reset();
        listener_.reset();
    }

    bool connect_pair()
    {
        // The listener and connector intentionally have different result
        // types, matching their public interfaces.
        auto accept_result = std::make_shared<std::optional<AcceptResult>>();

        auto connect_result = std::make_shared<std::optional<ConnectResult>>();

        std::stop_source accept_stop;
        std::stop_source connect_stop;

        io_.restart();

        listener_->async_accept(accept_stop.get_token(), [accept_result](AcceptResult result) { accept_result->emplace(std::move(result)); });

        connector_->async_connect(local_endpoint_, connect_stop.get_token(), [connect_result](ConnectResult result) { connect_result->emplace(std::move(result)); });

        // Both operations, including TLS handshakes, are driven by
        // the same io_context.
        io_.run_for(5s);

        if (!accept_result->has_value() || !connect_result->has_value())
        {
            accept_stop.request_stop();
            connect_stop.request_stop();

            // Process cancellation completions, if any.
            io_.restart();
            io_.run_for(1s);
        }

        if (!connect_result->has_value())
        {
            ADD_FAILURE() << "TLS client connection timed out";
            return false;
        }

        if (!accept_result->has_value())
        {
            ADD_FAILURE() << "TLS server accept timed out";
            return false;
        }

        if (!(**connect_result))
        {
            ADD_FAILURE() << "TLS client connection failed: " << (**connect_result).error().message;

            return false;
        }

        if (!(**accept_result))
        {
            ADD_FAILURE() << "TLS server accept failed: " << (**accept_result).error().message;

            return false;
        }

        client_transport_ = std::move(**connect_result).value();

        server_transport_ = std::move(**accept_result).value();

        return true;
    }

    void run_io(std::chrono::steady_clock::duration timeout = 5s)
    {
        io_.restart();
        io_.run_for(timeout);
    }

    asio::io_context io_;

    TemporaryDirectory temp_dir_;

    std::filesystem::path certificate_path_;
    std::filesystem::path private_key_path_;

    TlsContext::Ptr server_context_;
    TlsContext::Ptr client_context_;

    std::unique_ptr<TlsListener> listener_;
    std::unique_ptr<TlsConnector> connector_;

    transport::Endpoint local_endpoint_{};

    std::unique_ptr<TlsTransport> client_transport_;
    std::unique_ptr<ITransport> server_transport_;
};

// -----------------------------------------------------------------------------
// Certificate and context tests
// -----------------------------------------------------------------------------

TEST_F(TlsTransportTest, GeneratesSelfSignedCertificateAndPrivateKey)
{
    EXPECT_TRUE(std::filesystem::exists(certificate_path_));
    EXPECT_TRUE(std::filesystem::exists(private_key_path_));

    EXPECT_GT(std::filesystem::file_size(certificate_path_), 0u);
    EXPECT_GT(std::filesystem::file_size(private_key_path_), 0u);
}

TEST_F(TlsTransportTest, DoesNotOverwriteExistingCertificate)
{
    const auto original_size = std::filesystem::file_size(certificate_path_);

    auto result = TlsContext::generate_self_signed_certificate(certificate_path_.string(), private_key_path_.string(), "replacement");

    EXPECT_FALSE(result);

    EXPECT_EQ(std::filesystem::file_size(certificate_path_), original_size);
}

TEST_F(TlsTransportTest, RejectsMismatchedCertificateAndPrivateKey)
{
    const auto other_certificate = temp_dir_.path() / "other-cert.pem";

    const auto other_key = temp_dir_.path() / "other-key.pem";

    auto generation_result = TlsContext::generate_self_signed_certificate(other_certificate.string(), other_key.string(), "other-server");

    ASSERT_TRUE(generation_result) << generation_result.error().message;

    auto result = TlsContext::create_server(certificate_path_.string(), other_key.string());

    EXPECT_FALSE(result);
}

TEST_F(TlsTransportTest, RejectsMissingCertificateFile)
{
    const auto missing_certificate = temp_dir_.path() / "missing.pem";

    auto result = TlsContext::create_server(missing_certificate.string(), private_key_path_.string());

    EXPECT_FALSE(result);
}

// -----------------------------------------------------------------------------
// TLS connection tests
// -----------------------------------------------------------------------------

TEST_F(TlsTransportTest, EstablishesTlsConnection)
{
    ASSERT_TRUE(connect_pair());

    ASSERT_NE(client_transport_, nullptr);
    ASSERT_NE(server_transport_, nullptr);
}

TEST_F(TlsTransportTest, ClientReceivesServerSpkiFingerprint)
{
    ASSERT_TRUE(connect_pair());

    const auto fingerprint = client_transport_->peer_spki_sha256();

    ASSERT_TRUE(fingerprint.has_value());

    const auto expected = calculate_certificate_fingerprint(certificate_path_);

    EXPECT_EQ(*fingerprint, expected);
}

TEST_F(TlsTransportTest, ServerFingerprintIsEmptyWithoutClientCertificate)
{
    ASSERT_TRUE(connect_pair());

    // ITlsServer exposes ITransport, but the accepted implementation
    // is TlsTransport.
    auto* tls_transport = dynamic_cast<TlsTransport*>(server_transport_.get());

    ASSERT_NE(tls_transport, nullptr);

    // The client context does not configure a client certificate.
    EXPECT_FALSE(tls_transport->peer_spki_sha256().has_value());
}

// -----------------------------------------------------------------------------
// Data transfer tests
// -----------------------------------------------------------------------------

TEST_F(TlsTransportTest, TransfersDataFromClientToServer)
{
    ASSERT_TRUE(connect_pair());

    const std::array<std::uint8_t, 5> payload{'h', 'e', 'l', 'l', 'o'};

    std::array<std::uint8_t, 32> receive_buffer{};

    auto write_result = std::make_shared<std::optional<WriteResult>>();

    auto read_result = std::make_shared<std::optional<ReadResult>>();

    server_transport_->async_read_some(receive_buffer, {}, [read_result](ReadResult result) { read_result->emplace(std::move(result)); });

    client_transport_->async_write_some(payload, {}, [write_result](WriteResult result) { write_result->emplace(std::move(result)); });

    run_io();

    ASSERT_TRUE(write_result->has_value()) << "TLS write timed out";

    ASSERT_TRUE(read_result->has_value()) << "TLS read timed out";

    ASSERT_TRUE(**write_result) << (**write_result).error().message;

    ASSERT_TRUE(**read_result) << (**read_result).error().message;

    const auto bytes_written = std::move(**write_result).value();

    const auto read = std::move(**read_result).value();

    ASSERT_GT(bytes_written, 0u);
    ASSERT_EQ(read.bytes_transferred, bytes_written);

    EXPECT_TRUE(std::equal(payload.begin(), payload.begin() + bytes_written, receive_buffer.begin()));
}

TEST_F(TlsTransportTest, TransfersDataFromServerToClient)
{
    ASSERT_TRUE(connect_pair());

    const std::array<std::uint8_t, 4> payload{0x10, 0x20, 0x30, 0x40};

    std::array<std::uint8_t, 32> receive_buffer{};

    auto write_result = std::make_shared<std::optional<WriteResult>>();

    auto read_result = std::make_shared<std::optional<ReadResult>>();

    client_transport_->async_read_some(receive_buffer, {}, [read_result](ReadResult result) { read_result->emplace(std::move(result)); });

    server_transport_->async_write_some(payload, {}, [write_result](WriteResult result) { write_result->emplace(std::move(result)); });

    run_io();

    ASSERT_TRUE(write_result->has_value()) << "TLS write timed out";

    ASSERT_TRUE(read_result->has_value()) << "TLS read timed out";

    ASSERT_TRUE(**write_result) << (**write_result).error().message;

    ASSERT_TRUE(**read_result) << (**read_result).error().message;

    const auto bytes_written = std::move(**write_result).value();

    const auto read = std::move(**read_result).value();

    ASSERT_GT(bytes_written, 0u);
    ASSERT_EQ(read.bytes_transferred, bytes_written);

    EXPECT_TRUE(std::equal(payload.begin(), payload.begin() + bytes_written, receive_buffer.begin()));
}

// -----------------------------------------------------------------------------
// Close tests
// -----------------------------------------------------------------------------

TEST_F(TlsTransportTest, CloseCanBeCalledMoreThanOnce)
{
    ASSERT_TRUE(connect_pair());

    EXPECT_NO_THROW(client_transport_->close());
    EXPECT_NO_THROW(client_transport_->close());

    EXPECT_NO_THROW(server_transport_->close());
    EXPECT_NO_THROW(server_transport_->close());

    run_io(1s);
}

TEST_F(TlsTransportTest, ClosingClientCompletesServerRead)
{
    ASSERT_TRUE(connect_pair());

    std::array<std::uint8_t, 16> receive_buffer{};

    auto read_result = std::make_shared<std::optional<ReadResult>>();

    server_transport_->async_read_some(receive_buffer, {}, [read_result](ReadResult result) { read_result->emplace(std::move(result)); });

    client_transport_->close();

    run_io();

    ASSERT_TRUE(read_result->has_value()) << "Server read did not complete after client close";

    // A TLS peer may report an abrupt shutdown as an error
    // (for example, stream_truncated), rather than clean EOF.
    EXPECT_TRUE(!(**read_result) || (**read_result).value().eof);
}

} // namespace

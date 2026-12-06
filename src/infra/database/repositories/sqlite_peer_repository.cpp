#include "infra/database/repositories/sqlite_peer_repository.h"
#include "infra/database/repositories/sqlite_repository_utils.h"

#include <algorithm>
#include <limits>
#include <optional>
#include <string>
#include <string_view>

namespace infra
{
using namespace sqlite_detail;

namespace
{

const char* to_string(PeerTrustStatus status)
{
    switch (status)
    {
    case PeerTrustStatus::Unverified:
        return "unverified";
    case PeerTrustStatus::Trusted:
        return "trusted";
    }
    return nullptr;
}

const char* to_string(PeerTrustMethod method)
{
    switch (method)
    {
    case PeerTrustMethod::Fingerprint:
        return "fingerprint";
    case PeerTrustMethod::Tofu:
        return "tofu";
    }
    return nullptr;
}

Result<std::string> read_text(sqlite3_stmt* statement, int column, const std::string& field_name)
{
    if (sqlite3_column_type(statement, column) == SQLITE_NULL)
        return Error{"peer record has a null " + field_name};

    const auto* text = sqlite3_column_text(statement, column);
    const int size = sqlite3_column_bytes(statement, column);
    if (!text)
    {
        if (size == 0)
            return std::string{};
        return Error{"cannot read peer " + field_name};
    }
    return std::string{reinterpret_cast<const char*>(text), static_cast<std::size_t>(size)};
}

Result<PeerTrustStatus> parse_trust_status(std::string_view value)
{
    if (value == "unverified")
        return PeerTrustStatus::Unverified;
    if (value == "trusted")
        return PeerTrustStatus::Trusted;
    return Error{"peer record has an unknown trust_status"};
}

Result<std::optional<PeerTrustMethod>> parse_trust_method(std::optional<std::string_view> value)
{
    if (!value)
        return std::optional<PeerTrustMethod>{};
    if (*value == "fingerprint")
        return std::optional<PeerTrustMethod>{PeerTrustMethod::Fingerprint};
    if (*value == "tofu")
        return std::optional<PeerTrustMethod>{PeerTrustMethod::Tofu};
    return Error{"peer record has an unknown trust_method"};
}

template <std::size_t N> Result<std::array<std::uint8_t, N>> read_blob(sqlite3_stmt* statement, int column, const std::string& field_name)
{
    const int size = sqlite3_column_bytes(statement, column);
    const auto* data = static_cast<const std::uint8_t*>(sqlite3_column_blob(statement, column));
    if (size != static_cast<int>(N) || !data)
        return Error{"peer record has an invalid " + field_name + " length"};

    std::array<std::uint8_t, N> value{};
    std::copy(data, data + N, value.begin());
    return value;
}

Result<PeerRecord> read_peer(sqlite3_stmt* statement)
{
    auto peer_id_text = read_text(statement, 0, "peer_id");
    if (!peer_id_text)
        return peer_id_text.error();
    auto peer_id = domain::PeerId::from_base32(peer_id_text.value());
    if (!peer_id)
        return Error{"peer record has an invalid peer_id: " + peer_id.error().message};

    auto display_name = read_text(statement, 1, "display_name");
    if (!display_name)
        return display_name.error();
    auto ed25519_key = read_blob<32>(statement, 2, "ed25519_public_key");
    if (!ed25519_key)
        return ed25519_key.error();
    auto noise_key = read_blob<32>(statement, 3, "noise_static_public_key");
    if (!noise_key)
        return noise_key.error();
    auto signature = read_blob<64>(statement, 4, "noise_key_signature");
    if (!signature)
        return signature.error();

    auto trust_status_text = read_text(statement, 5, "trust_status");
    if (!trust_status_text)
        return trust_status_text.error();
    auto trust_status = parse_trust_status(trust_status_text.value());
    if (!trust_status)
        return trust_status.error();

    std::optional<std::string> trust_method_text;
    if (sqlite3_column_type(statement, 6) != SQLITE_NULL)
    {
        auto text = read_text(statement, 6, "trust_method");
        if (!text)
            return text.error();
        trust_method_text = std::move(text).value();
    }
    auto trust_method = parse_trust_method(trust_method_text ? std::optional<std::string_view>{*trust_method_text} : std::nullopt);
    if (!trust_method)
        return trust_method.error();

    PeerRecord peer;
    peer.peer_id = std::move(peer_id).value();
    peer.display_name = std::move(display_name).value();
    peer.ed25519_public_key = std::move(ed25519_key).value();
    peer.noise_static_public_key = std::move(noise_key).value();
    peer.noise_key_signature = std::move(signature).value();
    peer.trust_status = trust_status.value();
    peer.trust_method = trust_method.value();
    peer.created_at = sqlite3_column_int64(statement, 7);
    if (sqlite3_column_type(statement, 8) != SQLITE_NULL)
        peer.last_seen_at = sqlite3_column_int64(statement, 8);

    if ((peer.trust_status == PeerTrustStatus::Unverified && peer.trust_method) || (peer.trust_status == PeerTrustStatus::Trusted && !peer.trust_method))
        return Error{"peer record has inconsistent trust_status and trust_method"};

    return peer;
}

Result<void> bind_string(sqlite3* db, sqlite3_stmt* statement, int index, std::string_view value, const char* context)
{
    if (value.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        return Error{std::string{context} + ": text value is too large"};
    return bind_ok(db, bind_text(statement, index, value), context);
}

template <std::size_t N> Result<void> bind_blob(sqlite3* db, sqlite3_stmt* statement, int index, const std::array<std::uint8_t, N>& value, const char* context)
{
    return bind_ok(db, sqlite3_bind_blob(statement, index, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT), context);
}

Result<void> bind_peer_id(sqlite3* db, sqlite3_stmt* statement, int index, const domain::PeerId& peer_id, const char* context)
{
    return bind_string(db, statement, index, peer_id.to_base32(), context);
}

constexpr const char* kPeerColumns = "peer_id, display_name, ed25519_public_key, noise_static_public_key, "
                                     "noise_key_signature, trust_status, trust_method, created_at, last_seen_at";

} // namespace

Result<void> SqlitePeerRepository::insert(const PeerRecord& peer)
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();

    const char* status = to_string(peer.trust_status);
    if (!status)
        return Error{"cannot insert peer with an invalid trust status"};

    sqlite3* db = database_.native_handle();
    Statement statement(db,
                        "INSERT INTO peers(peer_id,display_name,ed25519_public_key,noise_static_public_key,noise_key_signature,trust_status,trust_method,created_at,last_seen_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?)");
    if (!statement.prepared())
        return error(db, "cannot prepare peer insert", statement.code());

    auto result = bind_peer_id(db, statement.get(), 1, peer.peer_id, "cannot bind peer_id");
    if (!result)
        return result;
    result = bind_string(db, statement.get(), 2, peer.display_name, "cannot bind display_name");
    if (!result)
        return result;
    result = bind_blob(db, statement.get(), 3, peer.ed25519_public_key, "cannot bind Ed25519 public key");
    if (!result)
        return result;
    result = bind_blob(db, statement.get(), 4, peer.noise_static_public_key, "cannot bind Noise public key");
    if (!result)
        return result;
    result = bind_blob(db, statement.get(), 5, peer.noise_key_signature, "cannot bind Noise key signature");
    if (!result)
        return result;
    result = bind_string(db, statement.get(), 6, status, "cannot bind trust_status");
    if (!result)
        return result;

    if (peer.trust_method)
    {
        const char* method = to_string(*peer.trust_method);
        if (!method)
            return Error{"cannot insert peer with an invalid trust method"};
        result = bind_string(db, statement.get(), 7, method, "cannot bind trust_method");
    }
    else
    {
        result = bind_ok(db, sqlite3_bind_null(statement.get(), 7), "cannot bind trust_method");
    }
    if (!result)
        return result;

    result = bind_ok(db, sqlite3_bind_int64(statement.get(), 8, peer.created_at), "cannot bind created_at");
    if (!result)
        return result;
    result = peer.last_seen_at ? bind_ok(db, sqlite3_bind_int64(statement.get(), 9, *peer.last_seen_at), "cannot bind last_seen_at")
                               : bind_ok(db, sqlite3_bind_null(statement.get(), 9), "cannot bind last_seen_at");
    if (!result)
        return result;

    return step_done(db, statement, "cannot insert peer");
}

Result<std::optional<PeerRecord>> SqlitePeerRepository::find(const domain::PeerId& peer_id) const
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();

    sqlite3* db = database_.native_handle();
    const std::string sql = std::string{"SELECT "} + kPeerColumns + " FROM peers WHERE peer_id=?";
    Statement statement(db, sql.c_str());
    if (!statement.prepared())
        return error(db, "cannot prepare peer lookup", statement.code());
    auto result = bind_peer_id(db, statement.get(), 1, peer_id, "cannot bind peer_id");
    if (!result)
        return result.error();

    const int rc = statement.step();
    if (rc == SQLITE_DONE)
    {
        const int finish_rc = statement.finish();
        if (finish_rc != SQLITE_OK)
            return error(db, "cannot finish peer lookup", finish_rc);
        return std::optional<PeerRecord>{};
    }
    if (rc != SQLITE_ROW)
        return error(db, "cannot read peer", rc);

    auto peer = read_peer(statement.get());
    if (!peer)
        return peer.error();
    const int finish_rc = statement.finish();
    if (finish_rc != SQLITE_OK)
        return error(db, "cannot finish peer lookup", finish_rc);
    return std::optional<PeerRecord>{std::move(peer).value()};
}

Result<std::vector<PeerRecord>> SqlitePeerRepository::list() const
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();

    sqlite3* db = database_.native_handle();
    const std::string sql = std::string{"SELECT "} + kPeerColumns + " FROM peers ORDER BY peer_id";
    Statement statement(db, sql.c_str());
    if (!statement.prepared())
        return error(db, "cannot prepare peer list", statement.code());

    std::vector<PeerRecord> peers;
    int rc = SQLITE_OK;
    while ((rc = statement.step()) == SQLITE_ROW)
    {
        auto peer = read_peer(statement.get());
        if (!peer)
            return peer.error();
        peers.push_back(std::move(peer).value());
    }
    if (rc != SQLITE_DONE)
        return error(db, "cannot read peer list", rc);

    const int finish_rc = statement.finish();
    if (finish_rc != SQLITE_OK)
        return error(db, "cannot finish peer list", finish_rc);
    return peers;
}

Result<void> SqlitePeerRepository::update_last_seen(const domain::PeerId& peer_id, std::int64_t timestamp)
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();

    sqlite3* db = database_.native_handle();
    Statement statement(db, "UPDATE peers SET last_seen_at=? WHERE peer_id=?");
    if (!statement.prepared())
        return error(db, "cannot prepare last_seen_at update", statement.code());
    auto result = bind_ok(db, sqlite3_bind_int64(statement.get(), 1, timestamp), "cannot bind last_seen_at");
    if (!result)
        return result;
    result = bind_peer_id(db, statement.get(), 2, peer_id, "cannot bind peer_id");
    if (!result)
        return result;
    result = step_done(db, statement, "cannot update last_seen_at");
    if (!result)
        return result;
    if (sqlite3_changes(db) == 0)
        return Error{"peer not found"};
    return {};
}

Result<void> SqlitePeerRepository::set_trust(const domain::PeerId& peer_id, PeerTrustMethod method)
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();
    const char* method_text = to_string(method);
    if (!method_text)
        return Error{"cannot set an invalid peer trust method"};

    sqlite3* db = database_.native_handle();
    Statement statement(db, "UPDATE peers SET trust_status='trusted',trust_method=? WHERE peer_id=?");
    if (!statement.prepared())
        return error(db, "cannot prepare peer trust update", statement.code());
    auto result = bind_string(db, statement.get(), 1, method_text, "cannot bind trust_method");
    if (!result)
        return result;
    result = bind_peer_id(db, statement.get(), 2, peer_id, "cannot bind peer_id");
    if (!result)
        return result;
    result = step_done(db, statement, "cannot update peer trust");
    if (!result)
        return result;
    if (sqlite3_changes(db) == 0)
        return Error{"peer not found"};
    return {};
}

Result<void> SqlitePeerRepository::update_noise_key(const domain::PeerId& peer_id, const std::array<std::uint8_t, 32>& public_key, const std::array<std::uint8_t, 64>& signature)
{
    auto open = ensure_open(database_);
    if (!open)
        return open.error();

    sqlite3* db = database_.native_handle();
    Statement statement(db, "UPDATE peers SET noise_static_public_key=?,noise_key_signature=? WHERE peer_id=? AND trust_status='trusted'");
    if (!statement.prepared())
        return error(db, "cannot prepare Noise key update", statement.code());
    auto result = bind_blob(db, statement.get(), 1, public_key, "cannot bind Noise public key");
    if (!result)
        return result;
    result = bind_blob(db, statement.get(), 2, signature, "cannot bind Noise key signature");
    if (!result)
        return result;
    result = bind_peer_id(db, statement.get(), 3, peer_id, "cannot bind peer_id");
    if (!result)
        return result;
    result = step_done(db, statement, "cannot update Noise key");
    if (!result)
        return result;
    if (sqlite3_changes(db) == 0)
        return Error{"peer not found or peer is not trusted"};
    return {};
}

} // namespace infra

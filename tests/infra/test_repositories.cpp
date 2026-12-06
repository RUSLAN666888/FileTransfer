#include "infra/database/migrator.h"
#include "infra/database/repositories/sqlite_blocklist_repository.h"
#include "infra/database/repositories/sqlite_checkpoint_repository.h"
#include "infra/database/repositories/sqlite_history_repository.h"
#include "infra/database/repositories/sqlite_log_repository.h"
#include "infra/database/repositories/sqlite_peer_repository.h"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;

namespace peer_repository_tests
{

namespace
{

domain::PeerId make_peer_id(std::uint8_t first_byte)
{
    std::array<std::uint8_t, 32> hash{};
    hash[0] = first_byte;
    return domain::PeerId::from_sha256_truncated(hash);
}

class PeerRepositoryTest : public ::testing::Test
{
  protected:
    fs::path dir;
    infra::Database database;
    std::unique_ptr<infra::SqlitePeerRepository> repository;

    void SetUp() override
    {
        dir = fs::temp_directory_path() / ("ft_peer_repository_test_" + std::to_string(std::rand()));
        fs::create_directories(dir);
        ASSERT_TRUE(database.open((dir / "test.sqlite").string()));
        infra::Migrator migrator;
        ASSERT_TRUE(migrator.migrate(database));
        repository = std::make_unique<infra::SqlitePeerRepository>(database);
    }

    void TearDown() override
    {
        repository.reset();
        database.close();
        std::error_code ec;
        fs::remove_all(dir, ec);
    }

    static infra::PeerRecord make_peer(std::uint8_t id_byte)
    {
        infra::PeerRecord peer;
        peer.peer_id = make_peer_id(id_byte);
        peer.display_name = "Peer " + std::to_string(id_byte);
        peer.ed25519_public_key.fill(id_byte);
        peer.noise_static_public_key.fill(static_cast<std::uint8_t>(id_byte + 1));
        peer.noise_key_signature.fill(static_cast<std::uint8_t>(id_byte + 2));
        peer.created_at = 1000 + id_byte;
        return peer;
    }
};

} // namespace

TEST_F(PeerRepositoryTest, InsertsAndFindsPeer)
{
    const auto peer = make_peer(1);
    ASSERT_TRUE(repository->insert(peer));

    auto result = repository->find(peer.peer_id);
    ASSERT_TRUE(result);
    ASSERT_TRUE(result.value().has_value());
    EXPECT_EQ(*result.value(), peer);
}

TEST_F(PeerRepositoryTest, MissingPeerReturnsEmptyOptional)
{
    auto result = repository->find(make_peer_id(2));
    ASSERT_TRUE(result);
    EXPECT_FALSE(result.value().has_value());
}

TEST_F(PeerRepositoryTest, DuplicateIdentityIsNotOverwritten)
{
    const auto peer = make_peer(3);
    ASSERT_TRUE(repository->insert(peer));

    auto replacement = peer;
    replacement.display_name = "Replacement";
    auto result = repository->insert(replacement);

    EXPECT_FALSE(result);
    auto stored = repository->find(peer.peer_id);
    ASSERT_TRUE(stored);
    ASSERT_TRUE(stored.value());
    EXPECT_EQ(stored.value()->display_name, peer.display_name);
}

TEST_F(PeerRepositoryTest, ListsPeersInPeerIdOrder)
{
    const auto first = make_peer(1);
    const auto second = make_peer(2);
    const auto third = make_peer(3);
    ASSERT_TRUE(repository->insert(third));
    ASSERT_TRUE(repository->insert(first));
    ASSERT_TRUE(repository->insert(second));

    auto result = repository->list();
    ASSERT_TRUE(result);
    ASSERT_EQ(result.value().size(), 3u);
    EXPECT_EQ(result.value()[0].peer_id, first.peer_id);
    EXPECT_EQ(result.value()[1].peer_id, second.peer_id);
    EXPECT_EQ(result.value()[2].peer_id, third.peer_id);
}

TEST_F(PeerRepositoryTest, UpdatesLastSeenTimestamp)
{
    const auto peer = make_peer(4);
    ASSERT_TRUE(repository->insert(peer));
    ASSERT_TRUE(repository->update_last_seen(peer.peer_id, 2000));

    auto result = repository->find(peer.peer_id);
    ASSERT_TRUE(result);
    ASSERT_TRUE(result.value());
    EXPECT_EQ(result.value()->last_seen_at, 2000);
}

TEST_F(PeerRepositoryTest, SetsTrustWithoutChangingKeys)
{
    const auto peer = make_peer(5);
    ASSERT_TRUE(repository->insert(peer));
    ASSERT_TRUE(repository->set_trust(peer.peer_id, infra::PeerTrustMethod::Fingerprint));

    auto result = repository->find(peer.peer_id);
    ASSERT_TRUE(result);
    ASSERT_TRUE(result.value());
    EXPECT_EQ(result.value()->trust_status, infra::PeerTrustStatus::Trusted);
    EXPECT_EQ(result.value()->trust_method, infra::PeerTrustMethod::Fingerprint);
    EXPECT_EQ(result.value()->ed25519_public_key, peer.ed25519_public_key);
    EXPECT_EQ(result.value()->noise_static_public_key, peer.noise_static_public_key);
    EXPECT_EQ(result.value()->noise_key_signature, peer.noise_key_signature);
}

TEST_F(PeerRepositoryTest, UpdatesNoiseKeyOnlyForTrustedPeer)
{
    const auto peer = make_peer(6);
    ASSERT_TRUE(repository->insert(peer));

    std::array<std::uint8_t, 32> new_noise_key{};
    new_noise_key.fill(42);
    std::array<std::uint8_t, 64> new_signature{};
    new_signature.fill(43);

    EXPECT_FALSE(repository->update_noise_key(peer.peer_id, new_noise_key, new_signature));

    ASSERT_TRUE(repository->set_trust(peer.peer_id, infra::PeerTrustMethod::Tofu));
    ASSERT_TRUE(repository->update_noise_key(peer.peer_id, new_noise_key, new_signature));

    auto result = repository->find(peer.peer_id);
    ASSERT_TRUE(result);
    ASSERT_TRUE(result.value());
    EXPECT_EQ(result.value()->noise_static_public_key, new_noise_key);
    EXPECT_EQ(result.value()->noise_key_signature, new_signature);
    EXPECT_EQ(result.value()->ed25519_public_key, peer.ed25519_public_key);
    EXPECT_EQ(result.value()->trust_status, infra::PeerTrustStatus::Trusted);
    EXPECT_EQ(result.value()->trust_method, infra::PeerTrustMethod::Tofu);
}

TEST_F(PeerRepositoryTest, UpdateOfUnknownPeerReturnsError)
{
    EXPECT_FALSE(repository->update_last_seen(make_peer_id(7), 3000));
    EXPECT_FALSE(repository->set_trust(make_peer_id(7), infra::PeerTrustMethod::Fingerprint));
}

TEST(PeerRepositoryClosedDatabaseTest, OperationsReturnErrors)
{
    infra::Database database;
    infra::SqlitePeerRepository repository(database);
    const auto id = make_peer_id(8);

    EXPECT_FALSE(repository.find(id));
    EXPECT_FALSE(repository.list());
    EXPECT_FALSE(repository.update_last_seen(id, 1));
}

} // namespace peer_repository_tests

namespace storage_repository_tests
{
namespace
{
domain::PeerId peer_id(std::uint8_t value)
{
    std::array<std::uint8_t, 32> hash{};
    hash[0] = value;
    return domain::PeerId::from_sha256_truncated(hash);
}
domain::TransferId transfer_id(const char* value)
{
    auto result = domain::TransferId::from_string(value);
    if (!result)
        throw std::runtime_error(result.error().message);
    return result.value();
}
class StorageRepositoriesTest : public ::testing::Test
{
  protected:
    fs::path dir;
    infra::Database db;
    std::unique_ptr<infra::SqliteCheckpointRepository> checkpoints;
    std::unique_ptr<infra::SqliteBlocklistRepository> blocklist;
    std::unique_ptr<infra::SqliteHistoryRepository> history;
    std::unique_ptr<infra::SqliteLogRepository> logs;
    void SetUp() override
    {
        dir = fs::temp_directory_path() / ("ft_storage_repositories_" + std::to_string(std::rand()));
        fs::create_directories(dir);
        ASSERT_TRUE(db.open((dir / "test.sqlite").string()));
        infra::Migrator migrator;
        ASSERT_TRUE(migrator.migrate(db));
        checkpoints = std::make_unique<infra::SqliteCheckpointRepository>(db);
        blocklist = std::make_unique<infra::SqliteBlocklistRepository>(db);
        history = std::make_unique<infra::SqliteHistoryRepository>(db);
        logs = std::make_unique<infra::SqliteLogRepository>(db);
    }
    void TearDown() override
    {
        logs.reset();
        history.reset();
        blocklist.reset();
        checkpoints.reset();
        db.close();
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
};
} // namespace

TEST_F(StorageRepositoriesTest, CheckpointUpsertFindListAndRemove)
{
    const auto id = transfer_id("018f1f2e-7b3c-7abc-8def-0123456789ab");
    ASSERT_TRUE(checkpoints->save({id, 1000, 250, 10}));
    ASSERT_TRUE(checkpoints->save({id, 1000, 500, 20}));
    auto found = checkpoints->find(id);
    ASSERT_TRUE(found);
    ASSERT_TRUE(found.value());
    EXPECT_EQ(found.value()->chunk_offset, 500u);
    EXPECT_EQ(found.value()->updated_at, 20);
    auto all = checkpoints->list();
    ASSERT_TRUE(all);
    ASSERT_EQ(all.value().size(), 1u);
    ASSERT_TRUE(checkpoints->remove(id));
    auto missing = checkpoints->find(id);
    ASSERT_TRUE(missing);
    EXPECT_FALSE(missing.value());
}

TEST_F(StorageRepositoriesTest, BlocklistAddContainsFindAndRemove)
{
    const auto id = peer_id(12);
    ASSERT_TRUE(blocklist->add({id, 123, "manual"}));
    auto contains = blocklist->contains(id);
    ASSERT_TRUE(contains);
    EXPECT_TRUE(contains.value());
    auto found = blocklist->find(id);
    ASSERT_TRUE(found);
    ASSERT_TRUE(found.value());
    EXPECT_EQ(found.value()->reason, "manual");
    auto all = blocklist->list();
    ASSERT_TRUE(all);
    ASSERT_EQ(all.value().size(), 1u);
    ASSERT_TRUE(blocklist->remove(id));
    contains = blocklist->contains(id);
    ASSERT_TRUE(contains);
    EXPECT_FALSE(contains.value());
}

TEST_F(StorageRepositoriesTest, AddDoesNotTouchCheckpoints)
{
    const auto tid = transfer_id("018f1f2e-7b3c-7abc-8def-0123456789ac");
    ASSERT_TRUE(checkpoints->save({tid, 4096, 2048, 100}));
    infra::HistoryRecord record{0, tid, peer_id(13), infra::TransferDirection::Outgoing, "archive.bin", 4096, infra::TransferFinalState::Done, 90, 110};
    auto inserted_id = history->add(record);
    ASSERT_TRUE(inserted_id);
    EXPECT_GT(inserted_id.value(), 0);

    // HistoryRepository must not manage checkpoints; that belongs to upper layers.
    auto cp = checkpoints->find(tid);
    ASSERT_TRUE(cp);
    ASSERT_TRUE(cp.value());
    EXPECT_EQ(cp.value()->chunk_offset, 2048u);

    auto entries = history->list();
    ASSERT_TRUE(entries);
    ASSERT_EQ(entries.value().size(), 1u);
    EXPECT_EQ(entries.value()[0].history_id, inserted_id.value());
    EXPECT_EQ(entries.value()[0].file_name, "archive.bin");
}

TEST_F(StorageRepositoriesTest, HistoryListUsesIdCursorAndLimit)
{
    const auto first_transfer = transfer_id("018f1f2e-7b3c-7abc-8def-0123456789ae");
    const auto second_transfer = transfer_id("018f1f2e-7b3c-7abc-8def-0123456789af");
    const auto third_transfer = transfer_id("018f1f2e-7b3c-7abc-8def-0123456789b0");

    const auto make_record = [](const domain::TransferId& tid, const char* name, std::int64_t finished_at)
    { return infra::HistoryRecord{0, tid, peer_id(14), infra::TransferDirection::Outgoing, name, 100, infra::TransferFinalState::Done, finished_at - 10, finished_at}; };

    auto first = history->add(make_record(first_transfer, "one.bin", 100));
    auto second = history->add(make_record(second_transfer, "two.bin", 200));
    auto third = history->add(make_record(third_transfer, "three.bin", 300));
    ASSERT_TRUE(first);
    ASSERT_TRUE(second);
    ASSERT_TRUE(third);
    EXPECT_LT(first.value(), second.value());
    EXPECT_LT(second.value(), third.value());

    auto page_one = history->list(0, 2);
    ASSERT_TRUE(page_one);
    ASSERT_EQ(page_one.value().size(), 2u);
    EXPECT_EQ(page_one.value()[0].history_id, first.value());
    EXPECT_EQ(page_one.value()[1].history_id, second.value());

    auto page_two = history->list(second.value(), 2);
    ASSERT_TRUE(page_two);
    ASSERT_EQ(page_two.value().size(), 1u);
    EXPECT_EQ(page_two.value()[0].history_id, third.value());

    auto empty_page = history->list(third.value(), 10);
    ASSERT_TRUE(empty_page);
    EXPECT_TRUE(empty_page.value().empty());

    auto zero_limit = history->list(0, 0);
    ASSERT_TRUE(zero_limit);
    EXPECT_TRUE(zero_limit.value().empty());
}

TEST_F(StorageRepositoriesTest, LogsAppendAndReadInIdOrder)
{
    auto first = logs->append({0, 100, infra::LogLevel::Info, "network", "connected"});
    ASSERT_TRUE(first);
    auto second = logs->append({0, 101, infra::LogLevel::Warning, "storage", "slow"});
    ASSERT_TRUE(second);
    auto entries = logs->list(first.value(), 10);
    ASSERT_TRUE(entries);
    ASSERT_EQ(entries.value().size(), 1u);
    EXPECT_EQ(entries.value()[0].id, second.value());
    EXPECT_EQ(entries.value()[0].level, infra::LogLevel::Warning);
}

TEST_F(StorageRepositoriesTest, RejectsInvalidCheckpointOffset) { EXPECT_FALSE(checkpoints->save({transfer_id("018f1f2e-7b3c-7abc-8def-0123456789ad"), 10, 11, 1})); }

} // namespace storage_repository_tests

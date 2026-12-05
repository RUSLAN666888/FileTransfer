#include "infra/database/migrator.h"

#include <gtest/gtest.h>

#include <sqlite3.h>

#include <cstdlib>
#include <filesystem>
#include <string>

namespace fs = std::filesystem;

namespace
{

class MigratorTest : public ::testing::Test
{
  protected:
    fs::path dir;

    void SetUp() override
    {
        dir = fs::temp_directory_path() / ("ft_migrator_test_" + std::to_string(std::rand()));
        fs::create_directories(dir);
    }

    void TearDown() override
    {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }

    std::string path() const { return (dir / "test.sqlite").string(); }
};

int user_version(sqlite3* db)
{
    sqlite3_stmt* statement = nullptr;
    EXPECT_EQ(sqlite3_prepare_v2(db, "PRAGMA user_version", -1, &statement, nullptr), SQLITE_OK);
    if (!statement)
        return -1;
    EXPECT_EQ(sqlite3_step(statement), SQLITE_ROW);
    const int version = sqlite3_column_int(statement, 0);
    sqlite3_finalize(statement);
    return version;
}

bool table_exists(sqlite3* db, const char* name)
{
    sqlite3_stmt* statement = nullptr;
    EXPECT_EQ(sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", -1, &statement, nullptr), SQLITE_OK);
    if (!statement)
        return false;
    sqlite3_bind_text(statement, 1, name, -1, SQLITE_STATIC);
    const bool exists = sqlite3_step(statement) == SQLITE_ROW;
    sqlite3_finalize(statement);
    return exists;
}

} // namespace

TEST_F(MigratorTest, CreatesInitialSchemaAndSetsVersion)
{
    infra::Database database;
    ASSERT_TRUE(database.open(path()));

    infra::Migrator migrator;
    ASSERT_TRUE(migrator.migrate(database));

    EXPECT_EQ(user_version(database.native_handle()), 1);
    EXPECT_TRUE(table_exists(database.native_handle(), "peers"));
    EXPECT_TRUE(table_exists(database.native_handle(), "checkpoints"));
    EXPECT_TRUE(table_exists(database.native_handle(), "blocklist"));
    EXPECT_TRUE(table_exists(database.native_handle(), "history"));
    EXPECT_TRUE(table_exists(database.native_handle(), "logs"));
}

TEST_F(MigratorTest, RunningAgainDoesNotChangeSchema)
{
    infra::Database database;
    ASSERT_TRUE(database.open(path()));

    infra::Migrator migrator;
    ASSERT_TRUE(migrator.migrate(database));
    ASSERT_TRUE(migrator.migrate(database));

    EXPECT_EQ(user_version(database.native_handle()), 1);
}

TEST_F(MigratorTest, ClosedDatabaseReturnsError)
{
    infra::Database database;
    infra::Migrator migrator;

    auto result = migrator.migrate(database);

    EXPECT_FALSE(result);
}

TEST_F(MigratorTest, RejectsDatabaseFromNewerApplicationVersion)
{
    infra::Database database;
    ASSERT_TRUE(database.open(path()));
    ASSERT_EQ(sqlite3_exec(database.native_handle(), "PRAGMA user_version = 99", nullptr, nullptr, nullptr), SQLITE_OK);

    infra::Migrator migrator;
    auto result = migrator.migrate(database);

    EXPECT_FALSE(result);
    EXPECT_EQ(user_version(database.native_handle()), 99);
}

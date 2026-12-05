#include "infra/database/database.h"

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <string>
#include <utility>

namespace fs = std::filesystem;

namespace
{

class DatabaseTest : public ::testing::Test
{
  protected:
    fs::path dir;

    void SetUp() override
    {
        dir = fs::temp_directory_path() / ("ft_database_test_" + std::to_string(std::rand()));
        fs::create_directories(dir);
    }

    void TearDown() override
    {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }

    std::string path(const std::string& name = "test.sqlite") const { return (dir / name).string(); }
};

std::string pragma_text(sqlite3* db, const char* sql)
{
    sqlite3_stmt* statement = nullptr;
    EXPECT_EQ(sqlite3_prepare_v2(db, sql, -1, &statement, nullptr), SQLITE_OK);
    if (!statement)
        return {};
    EXPECT_EQ(sqlite3_step(statement), SQLITE_ROW);
    const auto* value = sqlite3_column_text(statement, 0);
    const std::string result = value ? reinterpret_cast<const char*>(value) : "";
    sqlite3_finalize(statement);
    return result;
}

} // namespace

TEST_F(DatabaseTest, OpensFileDatabase)
{
    infra::Database db;
    EXPECT_FALSE(db.is_open());
    auto result = db.open(path());
    ASSERT_TRUE(result);
    EXPECT_TRUE(db.is_open());
    EXPECT_NE(db.native_handle(), nullptr);
}

TEST_F(DatabaseTest, EnablesForeignKeysAndWal)
{
    infra::Database db;
    ASSERT_TRUE(db.open(path()));
    EXPECT_EQ(pragma_text(db.native_handle(), "PRAGMA foreign_keys"), "1");
    EXPECT_EQ(pragma_text(db.native_handle(), "PRAGMA journal_mode"), "wal");
}

TEST_F(DatabaseTest, InMemoryDatabaseOpensAndEnablesForeignKeys)
{
    infra::Database db;
    ASSERT_TRUE(db.open(":memory:"));
    EXPECT_EQ(pragma_text(db.native_handle(), "PRAGMA foreign_keys"), "1");
    EXPECT_EQ(pragma_text(db.native_handle(), "PRAGMA journal_mode"), "memory");
}

TEST_F(DatabaseTest, InvalidPathReturnsErrorAndLeavesDatabaseClosed)
{
    infra::Database db;
    auto result = db.open(path("missing_dir/test.sqlite"));
    EXPECT_FALSE(result);
    EXPECT_FALSE(db.is_open());
    EXPECT_FALSE(result.error().message.empty());
}

TEST_F(DatabaseTest, EmptyPathFails)
{
    infra::Database db;
    auto result = db.open("");
    EXPECT_FALSE(result);
    EXPECT_FALSE(db.is_open());
}

TEST_F(DatabaseTest, CannotOpenTwice)
{
    infra::Database db;
    ASSERT_TRUE(db.open(path()));
    auto result = db.open(path("another.sqlite"));
    EXPECT_FALSE(result);
    EXPECT_TRUE(db.is_open());
}

TEST_F(DatabaseTest, CloseIsIdempotent)
{
    infra::Database db;
    EXPECT_TRUE(db.close());
    ASSERT_TRUE(db.open(path()));
    ASSERT_TRUE(db.close());
    EXPECT_FALSE(db.is_open());
    EXPECT_TRUE(db.close());
}

TEST_F(DatabaseTest, CanReopenAfterClose)
{
    infra::Database db;
    ASSERT_TRUE(db.open(path()));
    ASSERT_TRUE(db.close());
    EXPECT_TRUE(db.open(path()));
}

TEST_F(DatabaseTest, MoveTransfersConnectionOwnership)
{
    infra::Database first;
    ASSERT_TRUE(first.open(":memory:"));
    sqlite3* handle = first.native_handle();

    infra::Database second(std::move(first));
    EXPECT_FALSE(first.is_open());
    EXPECT_TRUE(second.is_open());
    EXPECT_EQ(second.native_handle(), handle);
}

TEST_F(DatabaseTest, MoveAssignmentClosesPreviousConnection)
{
    infra::Database first;
    infra::Database second;
    ASSERT_TRUE(first.open(":memory:"));
    ASSERT_TRUE(second.open(":memory:"));
    sqlite3* transferred = first.native_handle();

    second = std::move(first);
    EXPECT_FALSE(first.is_open());
    EXPECT_EQ(second.native_handle(), transferred);
}

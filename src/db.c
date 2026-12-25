#define _POSIX_C_SOURCE 200809L

#include "db.h"
#include "sqlite3.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static void format_now(char out[32]) {
    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    strftime(out, 32, "%Y-%m-%d %H:%M:%S", &tm_now);
}

static int exec_simple(sqlite3 *conn, const char *sql) {
    sqlite3_stmt *stmt = NULL;
    const char *tail = sql;
    while (tail && *tail != '\0') {
        int rc = sqlite3_prepare_v2(conn, tail, -1, &stmt, &tail);
        if (rc != SQLITE_OK) {
            return -1;
        }
        if (stmt) {
            rc = sqlite3_step(stmt);
            sqlite3_finalize(stmt);
            if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
                return -1;
            }
        }
    }
    return 0;
}

int db_open(db_t *db, const char *path) {
    memset(db, 0, sizeof(*db));
    if (sqlite3_open(path, &db->conn) != SQLITE_OK) {
        if (db->conn) {
            sqlite3_close(db->conn);
            db->conn = NULL;
        }
        return -1;
    }

    const char *init_sql =
        "PRAGMA journal_mode=WAL;"
        "PRAGMA foreign_keys=ON;"
        "PRAGMA busy_timeout=5000;"
        "CREATE TABLE IF NOT EXISTS connections ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  started_at TEXT NOT NULL,"
        "  ended_at TEXT,"
        "  local_addr TEXT NOT NULL,"
        "  peer_addr TEXT NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS messages ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  connection_id INTEGER REFERENCES connections(id),"
        "  timestamp TEXT NOT NULL,"
        "  direction TEXT NOT NULL,"
        "  peer_addr TEXT NOT NULL,"
        "  content TEXT NOT NULL,"
        "  delivered INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS file_transfers ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  connection_id INTEGER REFERENCES connections(id),"
        "  timestamp TEXT NOT NULL,"
        "  direction TEXT NOT NULL,"
        "  peer_addr TEXT NOT NULL,"
        "  filename TEXT NOT NULL,"
        "  file_size INTEGER NOT NULL,"
        "  sha256 TEXT,"
        "  status TEXT NOT NULL"
        ");";

    if (exec_simple(db->conn, init_sql) != 0) {
        sqlite3_close(db->conn);
        db->conn = NULL;
        return -1;
    }
    return 0;
}

void db_close(db_t *db) {
    if (db && db->conn) {
        sqlite3_close(db->conn);
        db->conn = NULL;
    }
}

int db_connection_start(db_t *db, const char *local_addr, const char *peer_addr,
                        int64_t *out_conn_id) {
    if (!db || !db->conn) return -1;

    const char *sql =
        "INSERT INTO connections (started_at, local_addr, peer_addr) VALUES (?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }

    char ts[32];
    format_now(ts);
    sqlite3_bind_text(stmt, 1, ts, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, local_addr ? local_addr : "unknown", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, peer_addr ? peer_addr : "unknown", -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        return -1;
    }
    if (out_conn_id) {
        *out_conn_id = (int64_t)sqlite3_last_insert_rowid(db->conn);
    }
    return 0;
}

int db_connection_end(db_t *db, int64_t conn_id) {
    if (!db || !db->conn || conn_id <= 0) return -1;

    const char *sql = "UPDATE connections SET ended_at = ? WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }

    char ts[32];
    format_now(ts);
    sqlite3_bind_text(stmt, 1, ts, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, conn_id);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int db_message_insert(db_t *db, int64_t conn_id, const char *direction,
                      const char *peer_addr, const char *content,
                      int delivered, int64_t *out_msg_id) {
    if (!db || !db->conn) return -1;

    const char *sql =
        "INSERT INTO messages (connection_id, timestamp, direction, peer_addr, content, delivered) "
        "VALUES (?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }

    char ts[32];
    format_now(ts);
    if (conn_id > 0) {
        sqlite3_bind_int64(stmt, 1, conn_id);
    } else {
        sqlite3_bind_null(stmt, 1);
    }
    sqlite3_bind_text(stmt, 2, ts, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, direction, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, peer_addr ? peer_addr : "unknown", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, content ? content : "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 6, delivered ? 1 : 0);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        return -1;
    }
    if (out_msg_id) {
        *out_msg_id = (int64_t)sqlite3_last_insert_rowid(db->conn);
    }
    return 0;
}

int db_message_mark_delivered(db_t *db, int64_t msg_id) {
    if (!db || !db->conn || msg_id <= 0) return -1;

    const char *sql = "UPDATE messages SET delivered = 1 WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, msg_id);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int db_file_insert(db_t *db, int64_t conn_id, const char *direction,
                   const char *peer_addr, const char *filename,
                   uint64_t file_size, const char *sha256_hex,
                   const char *status, int64_t *out_file_id) {
    if (!db || !db->conn) return -1;

    const char *sql =
        "INSERT INTO file_transfers "
        "(connection_id, timestamp, direction, peer_addr, filename, file_size, sha256, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }

    char ts[32];
    format_now(ts);
    if (conn_id > 0) {
        sqlite3_bind_int64(stmt, 1, conn_id);
    } else {
        sqlite3_bind_null(stmt, 1);
    }
    sqlite3_bind_text(stmt, 2, ts, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, direction, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, peer_addr ? peer_addr : "unknown", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, filename ? filename : "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 6, (int64_t)file_size);
    if (sha256_hex && sha256_hex[0] != '\0') {
        sqlite3_bind_text(stmt, 7, sha256_hex, -1, SQLITE_TRANSIENT);
    } else {
        sqlite3_bind_null(stmt, 7);
    }
    sqlite3_bind_text(stmt, 8, status, -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        return -1;
    }
    if (out_file_id) {
        *out_file_id = (int64_t)sqlite3_last_insert_rowid(db->conn);
    }
    return 0;
}

int db_file_update(db_t *db, int64_t file_id, const char *sha256_hex,
                   const char *status) {
    if (!db || !db->conn || file_id <= 0) return -1;

    const char *sql = "UPDATE file_transfers SET sha256 = COALESCE(?, sha256), status = ? WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    if (sha256_hex && sha256_hex[0] != '\0') {
        sqlite3_bind_text(stmt, 1, sha256_hex, -1, SQLITE_TRANSIENT);
    } else {
        sqlite3_bind_null(stmt, 1);
    }
    sqlite3_bind_text(stmt, 2, status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 3, file_id);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int db_list_history(db_t *db, int limit, db_msg_row_cb cb, void *userdata) {
    if (!db || !db->conn || !cb) return -1;
    if (limit <= 0) limit = 20;

    const char *sql =
        "SELECT timestamp, direction, peer_addr, content, delivered FROM ("
        "  SELECT id, timestamp, direction, peer_addr, content, delivered "
        "  FROM messages ORDER BY id DESC LIMIT ?"
        ") ORDER BY id ASC;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int(stmt, 1, limit);

    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *ts   = (const char *)sqlite3_column_text(stmt, 0);
        const char *dir  = (const char *)sqlite3_column_text(stmt, 1);
        const char *peer = (const char *)sqlite3_column_text(stmt, 2);
        const char *body = (const char *)sqlite3_column_text(stmt, 3);
        int delivered    = sqlite3_column_int(stmt, 4);
        cb(ts ? ts : "", dir ? dir : "", peer ? peer : "", body ? body : "", delivered, userdata);
        count++;
    }
    sqlite3_finalize(stmt);
    return count;
}

int db_list_files(db_t *db, int limit, db_file_row_cb cb, void *userdata) {
    if (!db || !db->conn || !cb) return -1;
    if (limit <= 0) limit = 20;

    const char *sql =
        "SELECT timestamp, direction, peer_addr, filename, file_size, sha256, status FROM ("
        "  SELECT id, timestamp, direction, peer_addr, filename, file_size, sha256, status "
        "  FROM file_transfers ORDER BY id DESC LIMIT ?"
        ") ORDER BY id ASC;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int(stmt, 1, limit);

    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *ts     = (const char *)sqlite3_column_text(stmt, 0);
        const char *dir    = (const char *)sqlite3_column_text(stmt, 1);
        const char *peer   = (const char *)sqlite3_column_text(stmt, 2);
        const char *fname  = (const char *)sqlite3_column_text(stmt, 3);
        int64_t fsize      = sqlite3_column_int64(stmt, 4);
        const char *hash   = (const char *)sqlite3_column_text(stmt, 5);
        const char *status = (const char *)sqlite3_column_text(stmt, 6);
        cb(ts ? ts : "", dir ? dir : "", peer ? peer : "",
           fname ? fname : "", fsize, hash ? hash : "", status ? status : "", userdata);
        count++;
    }
    sqlite3_finalize(stmt);
    return count;
}

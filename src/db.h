#ifndef NORELAY_DB_H
#define NORELAY_DB_H

#include <stdint.h>

typedef struct sqlite3 sqlite3;

typedef struct {
    sqlite3 *conn;
} db_t;

typedef void (*db_msg_row_cb)(const char *timestamp,
                              const char *direction,
                              const char *peer_addr,
                              const char *content,
                              int delivered,
                              void *userdata);

typedef void (*db_file_row_cb)(const char *timestamp,
                               const char *direction,
                               const char *peer_addr,
                               const char *filename,
                               int64_t file_size,
                               const char *sha256,
                               const char *status,
                               void *userdata);

int  db_open(db_t *db, const char *path);
void db_close(db_t *db);

int  db_connection_start(db_t *db, const char *local_addr, const char *peer_addr,
                         int64_t *out_conn_id);
int  db_connection_end(db_t *db, int64_t conn_id);

int  db_message_insert(db_t *db, int64_t conn_id, const char *direction,
                       const char *peer_addr, const char *content,
                       int delivered, int64_t *out_msg_id);
int  db_message_mark_delivered(db_t *db, int64_t msg_id);

int  db_file_insert(db_t *db, int64_t conn_id, const char *direction,
                    const char *peer_addr, const char *filename,
                    uint64_t file_size, const char *sha256_hex,
                    const char *status, int64_t *out_file_id);
int  db_file_update(db_t *db, int64_t file_id, const char *sha256_hex,
                    const char *status);

int  db_list_history(db_t *db, int limit, db_msg_row_cb cb, void *userdata);
int  db_list_files(db_t *db, int limit, db_file_row_cb cb, void *userdata);

#endif /* NORELAY_DB_H */

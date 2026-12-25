CC      ?= cc
CFLAGS  := -std=c11 -Wall -Wextra -Wpedantic -O2 -Isrc -Ivendor
SQLITE_CFLAGS := -std=c11 -O2 -Wno-discarded-qualifiers -Ivendor -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0
LDFLAGS :=

TARGET  := norelay

SRCS := \
	src/main.c \
	src/stun.c \
	src/proto.c \
	src/crypto.c \
	src/reliable.c \
	src/db.c \
	src/ui.c

OBJS := $(SRCS:.c=.o)
SQLITE_OBJ := vendor/sqlite3.o

SQLITE_URL := https://www.sqlite.org/2025/sqlite-amalgamation-3490100.zip
SQLITE_ZIP := vendor/sqlite-amalgamation.zip

.PHONY: all clean test test-crypto test-loopback fetch-sqlite

all: $(TARGET)

$(TARGET): $(OBJS) $(SQLITE_OBJ)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) $(SQLITE_OBJ)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

$(SQLITE_OBJ): vendor/sqlite3.c vendor/sqlite3.h
	$(CC) $(SQLITE_CFLAGS) -c -o $@ vendor/sqlite3.c

vendor/sqlite3.c vendor/sqlite3.h:
	@echo "SQLite amalgamation missing in vendor/. Run 'make fetch-sqlite' or place sqlite3.c and sqlite3.h into vendor/."
	@exit 1

fetch-sqlite:
	mkdir -p vendor
	curl -fsSL "$(SQLITE_URL)" -o "$(SQLITE_ZIP)"
	unzip -j -o "$(SQLITE_ZIP)" "*/sqlite3.c" "*/sqlite3.h" -d vendor
	rm -f "$(SQLITE_ZIP)"

tests/test_crypto: tests/test_crypto.c src/crypto.o
	$(CC) $(CFLAGS) -o $@ tests/test_crypto.c src/crypto.o

test-crypto: tests/test_crypto
	./tests/test_crypto

test-loopback: $(TARGET)
	chmod +x tests/test_loopback.sh
	./tests/test_loopback.sh

test: test-crypto test-loopback

clean:
	rm -f $(TARGET) $(OBJS) $(SQLITE_OBJ) tests/test_crypto

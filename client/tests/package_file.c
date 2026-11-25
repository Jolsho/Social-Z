/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "blob/blob_delete.h"
#include "feed/feed_page_codec.h"
#include "feed/feed_page_requests.h"
#include "feed/post_open.h"
#include "networking/context.h"
#include "sz_client/limits.h"
#include "package/package_load.h"
#include "networking/dispatch.h"
#include "package/package_codec.h"
#include "crypto/encrypted_blob.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <stdlib.h>
#include <sodium.h>

typedef struct TestFile {
    uint8_t* bytes;
    size_t size;
    bool reader;
} TestFile;

static struct {
    TestFile files[FS_SESSION_CAP], cached;
    HashT hash, get_label;
    FileCall pending, fail;
    StorageResult failure;
    StorageID id;
    Buffer* buffer;
    uint8_t* reply;
    size_t reply_size;
    uint64_t read_offset;
    size_t read_bytes, reads;
    size_t requests, pauses, resumes, aborts, commits;
    bool paused, reject_close, reject_begin, short_read;
    RequestKind request_kind;
    BlobRequest page_put;
    ContextID awaiting_put_reply;
    uint8_t upload[FEED_PAGE_HEADER_SIZE + 2 * POST_SIZE +
                   ENCRYPTED_BLOB_HEADER_SIZE + ENCRYPTED_CHUNK_OVERHEAD];
    size_t uploaded;
} host;

static StorageID output;
static StorageResult result;
static size_t completions;
static PackageFile downloaded;
static const HashT package_label = {{0x8c}};

static void ready(struct Client* cli, StorageID id, void* context) {
    (void)context;
    completions++;
    output = id;
    result = cli->fs.sessions[id].result;
}

static int queue(StorageID id, FileCall call, Buffer* buffer) {
    assert(!host.pending);
    host.id = id;
    host.pending = call;
    host.buffer = buffer;
    return CLIENT_OK;
}

int storage_open(struct Client* cli, StorageID id, StorageMode mode, const HashT* name) {
    (void)cli;
    if (mode == STORAGE_READ) {
        assert(name && hash_is_equal(name, &host.hash));
        host.files[id] = host.cached;
        host.files[id].reader = true;
    } else {
        assert(!name);
    }
    return queue(id, FILE_OPEN, NULL);
}

int storage_write(struct Client* cli, StorageID id, Buffer* buffer) {
    (void)cli;
    assert(buffer->size <= CRYPT_RECORD_MAX);
    return queue(id, FILE_WRITE, buffer);
}

int storage_close(struct Client* cli, StorageID id) {
    (void)cli;
    return host.reject_close ? CLIENT_ERR : queue(id, FILE_CLOSE, NULL);
}

int storage_commit(struct Client* cli, StorageID id, const HashT* name) {
    (void)cli;
    host.hash = *name;
    host.commits++;
    return queue(id, FILE_COMMIT, NULL);
}

int storage_read(struct Client* cli, StorageID id, uint64_t offset, Buffer* buffer) {
    (void)cli;
    host.read_offset = offset;
    host.reads++;
    return queue(id, FILE_READ, buffer);
}

int storage_seal(struct Client* cli, StorageID id) {
    (void)cli;
    (void)id;
    assert(!"Downloads commit plaintext without sealing ciphertext");
    return CLIENT_ERR;
}

int storage_remove(struct Client* cli, StorageID id, const HashT* name) {
    (void)cli;
    (void)id;
    (void)name;
    assert(!"No automatic cache eviction in this fixture");
    return CLIENT_ERR;
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    host.requests++;
    host.request_kind = 0;
    return host.reject_begin ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    if (host.request_kind == REQUEST_BLOB_PUT) {
        assert(buffer->size <= sizeof(host.upload) - host.uploaded);
        memcpy(host.upload + host.uploaded, buffer->b, buffer->size);
        host.uploaded += buffer->size;
    } else {
        Request request;
        assert(parse_request(&request, buffer->b, buffer->size) == 0);
        host.request_kind = request.kind;
        if (request.kind == REQUEST_BLOB_GET) {
            assert(hash_is_equal(&request.data.blob.label, &host.get_label));
        } else {
            assert(verify_blob_request_signature(&request));
            assert(memcmp(request.data.blob.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
            if (request.kind == REQUEST_BLOB_DELETE) {
                assert(hash_is_equal(&request.data.blob.label, &package_label));
            } else {
                assert(request.kind == REQUEST_BLOB_PUT);
                host.page_put = request.data.blob;
                host.uploaded = 0;
            }
        }
    }
    client_return_buffer(cli, buffer);
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    if (host.request_kind == REQUEST_BLOB_PUT) {
        assert(host.uploaded == host.page_put.ciphertext_size);
        host.awaiting_put_reply = id;
    } else if (host.request_kind == REQUEST_BLOB_DELETE) {
        uint8_t reply[BLOB_DELETE_RESPONSE_SIZE];
        marshal_blob_delete_response(reply);
        uint64_t consumed;
        assert(client_parse_response(cli, id, reply, sizeof(reply), &consumed) == CLIENT_PARSE_DONE);
        assert(consumed == sizeof(reply));
    } else if (host.reply) {
        uint64_t consumed;
        int parsed = client_parse_response(cli, id, host.reply, host.reply_size, &consumed);
        assert(parsed == CLIENT_PARSE_DONE || parsed == CLIENT_NOT_FOUND || parsed == CLIENT_PENDING);
        assert(consumed == host.reply_size);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    host.aborts++;
    host.paused = false;
}

void response_pause(struct Client* cli, ContextID id) {
    assert(cli->net.states[id].response_paused && !host.paused);
    host.paused = true;
    host.pauses++;
}

void response_resume(struct Client* cli, ContextID id) {
    assert(!cli->net.states[id].response_paused && host.paused);
    host.paused = false;
    host.resumes++;
}

// Only tests store entire files in RAM. The core retains two bounded pooled buffers.
static void complete(struct Client* cli) {
    FileCall call = host.pending;
    StorageID id = host.id;
    Buffer* buffer = host.buffer;
    TestFile* file = &host.files[id];
    StorageResult status = host.fail == call ? host.failure : STORAGE_OK;
    assert(call != FILE_NONE);
    host.pending = FILE_NONE;
    host.buffer = NULL;

    switch (call) {
        case FILE_OPEN:
            if (file->reader && !file->bytes && status == STORAGE_OK) {
                status = STORAGE_NOT_FOUND;
            }
            client_storage_ready(cli, id, status, file->size);
            break;
        case FILE_WRITE:
            if (status == STORAGE_OK) {
                file->bytes = realloc(file->bytes, file->size + buffer->size);
                assert(file->bytes);
                memcpy(file->bytes + file->size, buffer->b, buffer->size);
                file->size += buffer->size;
            }
            client_storage_buffer_ready(cli, id, buffer, status);
            break;
        case FILE_READ:
            if (status == STORAGE_OK) {
                assert(host.read_offset <= file->size);
                size_t remaining = file->size - host.read_offset;
                if (buffer->size > remaining) {
                    buffer->size = remaining;
                }
                if (host.short_read && buffer->size) {
                    buffer->size--;
                }
                memcpy(buffer->b, file->bytes + host.read_offset, buffer->size);
                host.read_bytes += buffer->size;
            }
            client_storage_buffer_ready(cli, id, buffer, status);
            break;
        case FILE_COMMIT:
            if (status == STORAGE_OK) {
                assert(!host.cached.bytes);
                host.cached = *file;
            } else {
                free(file->bytes);
            }
            *file = (TestFile){0};
            client_storage_finished(cli, id, status);
            break;
        case FILE_CLOSE:
            if (!file->reader) {
                free(file->bytes);
            }
            *file = (TestFile){0};
            client_storage_finished(cli, id, status);
            break;
        default:
            assert(!"Unexpected file operation");
    }
}

static void drain(struct Client* cli) {
    for (size_t turns = 0; filesystem_has_work(&cli->fs); turns++) {
        assert(turns < 100);
        if (host.pending) {
            complete(cli);
        }
        client_poll(cli);
    }
}

static struct Client* setup(uint64_t budget) {
    memset(&host, 0, sizeof(host));
    host.get_label = package_label;
    host.failure = STORAGE_ERROR;
    output = completions = 0;
    downloaded = (PackageFile){0};
    struct Client* cli = init_client(budget);
    assert(cli);
    return cli;
}

static void destroy(struct Client* cli) {
    assert(!cli->fs.active_count);
    assert(!downloaded.file && !downloaded.blobs);
    free(host.cached.bytes);
    destroy_client(cli);
}

static uint8_t* ciphertext(const Key* key, size_t plaintext_size, size_t* size, HashT* hash) {
    assert(plaintext_size >= PACKAGE_HEADER_SIZE + 8);
    uint8_t prefix[PACKAGE_HEADER_SIZE + 8] = {0, 1, 0, 0, 0, 1};
    prefix[13] = 42; // Creation time is 42 UTC seconds; the one-blob size follows.
    uint64_t payload = plaintext_size - sizeof(prefix);
    for (size_t i = sizeof(prefix); i > PACKAGE_HEADER_SIZE; payload >>= 8) {
        prefix[--i] = (uint8_t)payload;
    }
    *size = encrypted_blob_size(plaintext_size);
    uint8_t* bytes = malloc(*size);
    assert(bytes);
    BlobCrypt crypt = {0};
    assert(encrypt_blob_header(&crypt, bytes, key) == 0);
    size_t offset = ENCRYPTED_BLOB_HEADER_SIZE;
    for (size_t written = 0; written < plaintext_size;) {
        size_t take = plaintext_size - written;
        if (take > CRYPT_RECORD_MAX) {
            take = CRYPT_RECORD_MAX;
        }
        Buffer buffer = {bytes + offset, (uint32_t)(*size - offset), (uint32_t)take};
        for (size_t i = 0; i < take; i++) {
            size_t position = written + i;
            buffer.b[i] = position < sizeof(prefix) ? prefix[position] : (uint8_t)position;
        }
        written += take;
        assert(encrypt_blob_chunk(&crypt, &buffer, written == plaintext_size) == 0);
        offset += buffer.size;
    }
    assert(offset == *size);
    Hasher hasher = new_hasher();
    hash_update(&hasher, bytes, *size);
    *hash = hash_finalize(&hasher);
    return bytes;
}

static ContextID start(struct Client* cli, const Key* key, const HashT* hash) {
    ContextID id;
    assert(package_get_file(cli, key, &package_label, hash, key,
                            &downloaded, ready, NULL, &id) == CLIENT_OK);
    assert(cli->net.states[id].handler_id == HANDLER_ID_PACKAGE_FILE);
    assert(cli->net.states[id].context);
    drain(cli); // Opening staging initiates GET; a cache hit instead completes without a request.
    return id;
}

static void download(bool fragmented) {
    size_t length = CRYPT_RECORD_MAX * 4 + 13, size;
    Key key = {{7}};
    HashT hash;
    uint8_t* bytes = ciphertext(&key, length, &size, &hash);
    struct Client* cli = setup(length * 2);
    ContextID id = start(cli, &key, &hash);
    assert(host.requests == 1);
    size_t offset = 0;
    bool first = true;
    int parsed = CLIENT_OK;

    while (offset < size) {
        size_t take = fragmented ? 1023 : size - offset;
        if (take > size - offset) {
            take = size - offset;
        }
        size_t prefix = first ? BLOB_GET_HEADER_SIZE : 0;
        uint8_t* packet = malloc(prefix + take);
        assert(packet);
        if (first) {
            marshal_blob_get_header(packet, &hash, size);
        }
        memcpy(packet + prefix, bytes + offset, take);
        size_t position = 0;
        if (first && fragmented) {
            uint64_t consumed;
            assert(client_parse_response(cli, id, packet, 3, &consumed) == CLIENT_OK);
            assert(consumed == 3);
            position = consumed;
        }
        while (position < prefix + take) {
            uint64_t consumed;
            parsed = client_parse_response(
                cli, id, packet + position, prefix + take - position, &consumed
            );
            assert(parsed == CLIENT_OK || parsed == CLIENT_PARSE_DONE);
            position += consumed;
            if (host.paused && parsed != CLIENT_PARSE_DONE) {
                // More delivery while paused accepts nothing and leaves the held write untouched.
                Buffer snapshot = *host.buffer;
                uint64_t ignored;
                assert(client_parse_response(
                    cli, id, packet + position, prefix + take - position, &ignored
                ) == CLIENT_OK);
                assert(!ignored && host.buffer->b == snapshot.b && host.buffer->size == snapshot.size);
                complete(cli);
                client_poll(cli);
                assert(!host.paused);
            }
            assert(consumed || !host.paused);
        }
        memset(packet, 0xff, prefix + take); // Accepted bytes cannot depend on the host's lifetime.
        free(packet);
        offset += take;
        first = false;
        if (fragmented && host.pending == FILE_WRITE && parsed != CLIENT_PARSE_DONE) {
            // A fast write can finish while the other buffer holds only part of an encrypted chunk.
            complete(cli);
            client_poll(cli);
        }
    }
    assert(parsed == CLIENT_PARSE_DONE && !completions);
    drain(cli);
    assert(completions == 1 && result == STORAGE_OK);
    assert(cli->fs.sessions[output].readable && host.commits == 1);
    assert(host.cached.size == length);
    assert(downloaded.file == output && downloaded.blob_count == 1);
    assert(downloaded.blobs[0].offset == PACKAGE_HEADER_SIZE + 8 &&
           downloaded.blobs[0].size == length - (PACKAGE_HEADER_SIZE + 8));
    assert(downloaded.created_at == 42);
    for (size_t i = PACKAGE_HEADER_SIZE + 8; i < length; i++) {
        assert(host.cached.bytes[i] == (uint8_t)i);
    }
    assert(!ht_lookup(&cli->blob_store.table, &hash)); // No complete ciphertext enters the old RAM store.
    package_file_close(cli, &downloaded, ready, NULL);
    drain(cli);
    completions = 0;
    start(cli, &key, &hash);
    assert(completions == 1 && host.requests == 1); // Cache-first access needs no transport.
    FileCacheEntry* entry = ht_lookup(&cli->fs.cache.entries, &hash);
    assert(entry && entry->pins == 1);
    package_file_close(cli, &downloaded, ready, NULL);
    drain(cli);
    assert(entry->pins == 0);
    free(bytes);
    destroy(cli);
}

static void lost_cache_and_immediate_reply(void) {
    Key key = {{11}};
    HashT hash;
    size_t size;
    uint8_t* bytes = ciphertext(&key, 23, &size, &hash);
    struct Client* cli = setup(size);
    host.hash = hash;
    assert(file_cache_reserve_commit(&cli->fs.cache, &hash, 23) == STORAGE_OK);
    file_cache_complete_commit(&cli->fs.cache, &hash, true);
    // The core index says present, but this host has lost the cached file.
    size_t prefix = BLOB_GET_HEADER_SIZE;
    host.reply = malloc(prefix + size);
    assert(host.reply);
    host.reply_size = prefix + size;
    marshal_blob_get_header(host.reply, &hash, size);
    memcpy(host.reply + prefix, bytes, size);

    start(cli, &key, &hash); // end delivers synchronously during the staging-open callback.
    assert(completions == 1 && result == STORAGE_OK && host.requests == 1);
    assert(host.cached.size == 23 && file_cache_contains(&cli->fs.cache, &hash));
    package_file_close(cli, &downloaded, ready, NULL);
    drain(cli);
    free(host.reply);
    free(bytes);
    destroy(cli);
}

enum Failure {
    CANCEL_OPEN,
    CANCEL_WRITE,
    TRANSPORT_FAILURE,
    WRITE_FAILURE,
    CLOSE_REJECTED,
    CACHE_FULL,
    CORRUPT_CHUNK,
    HASH_MISMATCH,
    WRONG_KEY,
    OVERSIZED,
    WRONG_HEADER,
    BEGIN_REJECTED,
    OPEN_FAILURE,
    POOL_EMPTY,
    COMMIT_FAILURE,
    CANCEL_FINAL,
    CORRUPT_FINAL,
    FAILURE_CAP,
};

static void failures(void) {
    for (int scenario = 0; scenario < FAILURE_CAP; scenario++) {
        size_t size;
        Key key = {{9}};
        HashT hash;
        uint8_t* bytes = ciphertext(&key, CRYPT_RECORD_MAX * 3 + 7, &size, &hash);
        struct Client* cli = setup(scenario == CACHE_FULL ? 1 : size);
        ContextID id;
        bool before_open = scenario == CANCEL_OPEN || scenario == OPEN_FAILURE;
        if (scenario == OPEN_FAILURE) {
            host.fail = FILE_OPEN;
        }
        if (scenario == BEGIN_REJECTED) {
            host.reject_begin = true;
        }
        assert(package_get_file(
            cli, &key, &package_label, &hash, &key, &downloaded, ready, NULL, &id
        ) == CLIENT_OK);
        if (before_open) {
            if (scenario == CANCEL_OPEN) {
                assert(client_cancel_request(cli, id) == CLIENT_OK);
                assert(cli->net.states[id].state == CON_CLOSING);
            }
            drain(cli);
        } else {
            drain(cli);
        }

        void* exhausted[64] = {0};
        size_t acquired = 0;
        if (scenario == POOL_EMPTY) {
            for (; acquired < 64; acquired++) {
                size_t capacity = CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD;
                exhausted[acquired] = buffer_pool_pop(&cli->pool, &capacity);
                if (!exhausted[acquired]) {
                    break;
                }
            }
        }
        if (!completions) {
            size_t prefix = BLOB_GET_HEADER_SIZE;
            uint8_t* packet = malloc(prefix + size);
            assert(packet);
            uint64_t declared = scenario == OVERSIZED ? SZ_PACKAGE_CIPHERTEXT_MAX + 1 : size;
            marshal_blob_get_header(packet, &hash, declared);
            memcpy(packet + prefix, bytes, size);
            if (scenario == CORRUPT_CHUNK) {
                packet[prefix + ENCRYPTED_BLOB_HEADER_SIZE + 10] ^= 1;
            } else if (scenario == HASH_MISMATCH) {
                // Header names the expected hash, but the valid ciphertext has another hash.
                packet[BLOB_GET_RESPONSE_SIZE] ^= 1;
                HashT other = hash;
                other.b[0] ^= 1;
                assert(client_cancel_request(cli, id) == CLIENT_OK);
                drain(cli);
                completions = 0;
                id = start(cli, &key, &other);
            } else if (scenario == WRONG_KEY) {
                // Reencrypt under another key while continuing to expect the original key.
                Key wrong = {{10}};
                HashT other;
                size_t other_size;
                uint8_t* other_bytes = ciphertext(&wrong, CRYPT_RECORD_MAX * 3 + 7, &other_size, &other);
                assert(other_size == size);
                memcpy(packet + prefix, other_bytes, size);
                free(other_bytes);
            } else if (scenario == CORRUPT_FINAL) {
                packet[prefix + size - 1] ^= 1;
            } else if (scenario == WRONG_HEADER) {
                packet[BLOB_GET_RESPONSE_SIZE] ^= 1; // Wrong hash in the transport header.
            }

            size_t position = 0;
            while (position < prefix + size && !completions) {
                uint64_t consumed;
                int parsed = client_parse_response(
                    cli, id, packet + position, prefix + size - position, &consumed
                );
                position += consumed;
                if (parsed == CLIENT_ERR) {
                    break;
                }
                if (host.paused && parsed != CLIENT_PARSE_DONE) {
                    if (scenario == CANCEL_WRITE || scenario == TRANSPORT_FAILURE || scenario == CLOSE_REJECTED) {
                        Buffer held = *host.buffer;
                        if (scenario == CLOSE_REJECTED) {
                            host.reject_close = true;
                        }
                        if (scenario == TRANSPORT_FAILURE) {
                            host.paused = false;
                            assert(client_request_failed(cli, id) == CLIENT_ERR);
                        } else {
                            assert(client_cancel_request(cli, id) == CLIENT_OK);
                        }
                        assert(cli->net.states[id].state == CON_CLOSING);
                        assert(host.buffer->b == held.b && host.buffer->size == held.size);
                        ContextID other = networker_new_context(&cli->net);
                        assert(other > 0 && other != id);
                        networker_close_context(&cli->net, other);
                        break;
                    }
                    if (scenario == WRITE_FAILURE) {
                        host.fail = FILE_WRITE;
                    }
                    complete(cli);
                    client_poll(cli);
                    if (cli->net.states[id].state == CON_CLOSING ||
                        cli->net.states[id].state == CON_DEAD) {
                        break;
                    }
                }
                if (parsed == CLIENT_PARSE_DONE) {
                    assert(scenario == CACHE_FULL || scenario == COMMIT_FAILURE ||
                        scenario == CANCEL_FINAL);
                    if (scenario == COMMIT_FAILURE) {
                        host.fail = FILE_COMMIT;
                    } else if (scenario == CANCEL_FINAL) {
                        assert(client_cancel_request(cli, id) == CLIENT_OK);
                    }
                    break;
                }
            }
            free(packet);
            drain(cli);
        }
        assert(completions == 1 && result != STORAGE_OK);
        assert(!host.cached.bytes && !file_cache_contains(&cli->fs.cache, &hash));
        assert(cli->net.states[id].state == CON_DEAD);
        if (host.reject_close) {
            assert(cli->fs.sessions[output].state == FS_IDLE);
            host.reject_close = false;
            filesystem_close(&cli->fs, output);
            drain(cli);
        }
        for (size_t i = 0; i < acquired; i++) {
            assert(buffer_pool_push(&cli->pool, exhausted[i], cli->pool.buckets[2].buffer_size) == 0);
        }
        assert(cli->pool.buckets[2].available == cli->pool.buckets[2].capacity);
        free(bytes);
        destroy(cli);
    }
}

static uint8_t* package_bytes(size_t* size) {
    // Seventy entries force several metadata reads through the smallest pool buffer.
    Package package = {0};
    assert(package_init(&package, 70, 2004) == 0);
    package.created_at = -123;
    package.blobs[0] = (PackageBlob){.bytes = package.bytes, .size = 2000};
    package.blobs[69] = (PackageBlob){.bytes = package.bytes + 2000, .size = 4};
    for (size_t i = 0; i < package.size; i++) {
        package.bytes[i] = (uint8_t)i;
    }

    *size = PACKAGE_HEADER_SIZE + package.blob_count * 8 + package.size;
    uint8_t* bytes = malloc(*size + 1); // Extra byte for the trailing-data failure case.
    assert(bytes);
    PackageMarshaler marshaler = {0};
    size_t written;
    assert(marshal_package(&marshaler, &package, bytes, *size, &written) == PACKAGE_DONE);
    assert(written == *size);
    package_destroy(&package);
    return bytes;
}

static void cache_package(struct Client* cli, uint8_t* bytes, size_t size) {
    host.hash = (HashT){{91}};
    host.cached = (TestFile){.bytes = bytes, .size = size};
    assert(file_cache_reserve_commit(&cli->fs.cache, &host.hash, size) == STORAGE_OK);
    file_cache_complete_commit(&cli->fs.cache, &host.hash, true);
}

static void package_access(bool cached, int cancel_stage) {
    size_t size;
    uint8_t* bytes = package_bytes(&size);
    struct Client* cli = setup(size * 2);
    Key key = {{17}};
    PackageFile package = {0};
    ContextID id;

    if (cached) {
        cache_package(cli, bytes, size);
    } else {
        // Exercise the entire network -> authenticated plaintext file -> metadata flow.
        size_t cipher_size = encrypted_blob_size(size);
        uint8_t* cipher = malloc(cipher_size);
        assert(cipher);
        BlobCrypt crypt = {0};
        assert(encrypt_blob_header(&crypt, cipher, &key) == 0);
        Buffer buffer = {
            cipher + ENCRYPTED_BLOB_HEADER_SIZE,
            (uint32_t)(cipher_size - ENCRYPTED_BLOB_HEADER_SIZE), (uint32_t)size,
        };
        memcpy(buffer.b, bytes, size);
        assert(encrypt_blob_chunk(&crypt, &buffer, true) == 0);
        Hasher hasher = new_hasher();
        hash_update(&hasher, cipher, cipher_size);
        host.hash = hash_finalize(&hasher);

        host.reply_size = BLOB_GET_HEADER_SIZE + cipher_size;
        host.reply = malloc(host.reply_size);
        assert(host.reply);
        marshal_blob_get_header(host.reply, &host.hash, cipher_size);
        memcpy(host.reply + BLOB_GET_HEADER_SIZE, cipher, cipher_size);
        free(cipher);
        free(bytes);
    }

    assert(package_get_file(
        cli, &key, &package_label, &host.hash, &key, &package, ready, &package, &id
    ) == CLIENT_OK);
    assert(!completions && !package.blobs);
    void* operation = cli->net.states[id].context;
    assert(operation && cli->net.states[id].handler_id == HANDLER_ID_PACKAGE_FILE);
    if (cancel_stage) {
        // Keep the same operation through cache/open or download/commit, then cancel a metadata read.
        uint64_t target = cancel_stage == 1 ? 0 : PACKAGE_HEADER_SIZE;
        for (size_t turns = 0;
             host.pending != FILE_READ || host.read_offset != target; turns++) {
            assert(turns < 30 && !completions);
            assert(cli->net.states[id].context == operation);
            if (host.pending) {
                complete(cli);
            }
            client_poll(cli);
        }
        assert(!package.file && !package.blobs && !completions);
        Buffer snapshot = *host.buffer;
        size_t aborts = host.aborts;
        assert(client_cancel_request(cli, id) == CLIENT_OK);
        assert(cli->net.states[id].state == CON_CLOSING);
        assert(cli->net.states[id].context == operation && !completions);
        assert(host.buffer->b == snapshot.b && host.buffer->size == snapshot.size);
        assert(host.aborts == aborts); // Transport already finished, or was never needed.
        drain(cli);
        assert(completions == 1 && result != STORAGE_OK);
        assert(cli->net.states[id].state == CON_DEAD);
        assert(!package.file && !package.blobs);
        FileCacheEntry* entry = ht_lookup(&cli->fs.cache.entries, &host.hash);
        assert(entry && entry->pins == 0 && host.cached.bytes);
        free(host.reply);
        destroy(cli);
        return;
    }
    drain(cli);
    assert(completions == 1 && result == STORAGE_OK);
    assert(host.requests == (cached ? 0 : 1));
    assert(package.file == output && package.blob_count == 70 && package.created_at == -123);
    assert(package.blobs[0].offset == 574 && package.blobs[0].size == 2000);
    assert(package.blobs[1].size == 0);
    assert(package.blobs[69].offset == 2574 && package.blobs[69].size == 4);
    assert(host.read_bytes == 574);
    // A miss reuses download scratch; a cache hit uses the smallest pooled buffer.
    assert(host.reads == (cached ? 4 : 2));
    assert(cli->net.states[id].state == CON_DEAD);
    assert(!ht_lookup(&cli->blob_store.table, &host.hash));
    FileCacheEntry* entry = ht_lookup(&cli->fs.cache.entries, &host.hash);
    assert(entry && entry->pins == 1);

    uint8_t data[16];
    Buffer buffer = {data, sizeof(data), sizeof(data)};
    assert(package_file_read(cli, &package, 69, 1, &buffer, ready, NULL) == CLIENT_OK);
    assert(buffer.size == 3); // Clip a request to this blob, never spill into another one.
    assert(package_file_read(cli, &package, 0, 0, &buffer, ready, NULL) == CLIENT_ERR);
    drain(cli);
    assert(result == STORAGE_OK && buffer.size == 3);
    for (size_t i = 0; i < buffer.size; i++) {
        assert(data[i] == (uint8_t)(2001 + i));
    }

    buffer.size = sizeof(data);
    assert(package_file_read(cli, &package, 1, 0, &buffer, ready, NULL) == CLIENT_OK);
    drain(cli);
    assert(result == STORAGE_OK && buffer.size == 0);
    assert(package_file_read(cli, &package, 70, 0, &buffer, ready, NULL) == CLIENT_ERR);
    assert(package_file_read(cli, &package, 69, 5, &buffer, ready, NULL) == CLIENT_ERR);

    package_file_close(cli, &package, ready, NULL);
    assert(!package.file && !package.blobs && entry->pins == 1);
    drain(cli);
    assert(entry->pins == 0 && file_cache_contains(&cli->fs.cache, &host.hash));
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    free(host.reply);
    destroy(cli);
}

static void package_failures(void) {
    enum {
        BAD_VERSION, ZERO_COUNT, HUGE_COUNT, HUGE_SIZE, SHORT_PAYLOAD, TRAILING_DATA,
        READ_ERROR, SHORT_HEADER, SHORT_TABLE, CANCEL_HEADER, CANCEL_TABLE,
        REJECT_CLOSE, CANCEL_OPEN, SCENARIOS
    };

    for (int scenario = 0; scenario < SCENARIOS; scenario++) {
        size_t size;
        uint8_t* bytes = package_bytes(&size);
        if (scenario == BAD_VERSION) {
            bytes[1] = 2;
        } else if (scenario == ZERO_COUNT) {
            memset(bytes + 2, 0, 4);
        } else if (scenario == HUGE_COUNT) {
            memset(bytes + 2, 0xff, 4);
        } else if (scenario == HUGE_SIZE || scenario == REJECT_CLOSE) {
            memset(bytes + PACKAGE_HEADER_SIZE, 0xff, 8);
        } else if (scenario == SHORT_PAYLOAD) {
            size--;
        } else if (scenario == TRAILING_DATA) {
            bytes[size++] = 0;
        }

        struct Client* cli = setup(size * 2);
        cache_package(cli, bytes, size);
        Key key = {{17}};
        PackageFile package = {0};
        ContextID id;
        assert(package_get_file(
            cli, &key, &package_label, &host.hash, &key, &package, ready, NULL, &id
        ) == CLIENT_OK);
        if (scenario == CANCEL_OPEN) {
            assert(client_cancel_request(cli, id) == CLIENT_OK);
        } else {
            complete(cli);
            client_poll(cli); // Cached open starts the metadata header read.
            assert(host.pending == FILE_READ && !package.file);
            void* operation = cli->net.states[id].context;
            assert(operation && cli->net.states[id].state != CON_DEAD);
            if (scenario == READ_ERROR) {
                host.fail = FILE_READ;
            } else if (scenario == SHORT_HEADER) {
                host.short_read = true;
            } else if (scenario == CANCEL_HEADER) {
                assert(client_cancel_request(cli, id) == CLIENT_OK);
                assert(cli->net.states[id].state == CON_CLOSING);
                assert(cli->net.states[id].context == operation && !completions);
            } else if (scenario == SHORT_TABLE || scenario == CANCEL_TABLE) {
                complete(cli);
                client_poll(cli);
                assert(host.pending == FILE_READ && host.read_offset == PACKAGE_HEADER_SIZE);
                if (scenario == SHORT_TABLE) {
                    host.short_read = true;
                } else {
                    assert(client_cancel_request(cli, id) == CLIENT_OK);
                    assert(cli->net.states[id].state == CON_CLOSING);
                    assert(cli->net.states[id].context == operation && !completions);
                }
            } else if (scenario == REJECT_CLOSE) {
                host.reject_close = true;
            }
        }
        drain(cli);
        assert(completions == 1 && result != STORAGE_OK);
        assert(!package.file && !package.blobs && !package.blob_count);
        assert(cli->net.states[id].state == CON_DEAD);
        if (host.reject_close) {
            assert(cli->fs.sessions[output].state == FS_IDLE);
            host.reject_close = false;
            filesystem_close(&cli->fs, output);
            drain(cli);
        }
        FileCacheEntry* entry = ht_lookup(&cli->fs.cache.entries, &host.hash);
        assert(entry && entry->pins == 0);
        for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
            assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
        }
        destroy(cli);
    }
}

static void unavailable_package(BlobGetStatus status) {
    int terminal = status == BLOB_GET_NOT_FOUND ? CLIENT_NOT_FOUND : CLIENT_PENDING;
    StorageResult completion = status == BLOB_GET_NOT_FOUND ? STORAGE_NOT_FOUND : STORAGE_PENDING;
    for (int scenario = 0; scenario < 9; scenario++) {
        struct Client* cli = setup(1024);
        Key key = {{9}};
        HashT hash = {{7}};
        uint8_t response[BLOB_GET_RESPONSE_SIZE + 1] = {0};
        size_t length = marshal_blob_get_response(response, status);
        if (scenario == 1) {
            response[5] = 99;
        } else if (scenario == 2) {
            response[3] = REQUEST_BLOB_PUT;
        } else if (scenario == 3) {
            length--;
        } else if (scenario == 4) {
            length++;
        } else if (scenario == 8) {
            host.reply = response; // A terminal status may arrive from request_end().
            host.reply_size = length;
        }
        ContextID id = start(cli, &key, &hash);
        if (scenario != 8) {
            assert(!completions && host.requests == 1);
            if (scenario == 5) {
                uint8_t partial[BLOB_GET_HEADER_SIZE + 1] = {0};
                marshal_blob_get_header(partial, &hash, 100);
                uint64_t consumed;
                assert(client_parse_response(
                    cli, id, partial, sizeof(partial), &consumed
                ) == CLIENT_OK);
                assert(consumed == sizeof(partial));
            } else if (scenario == 7) {
                host.reject_close = true;
            }

            uint64_t consumed;
            int parsed = scenario == 6 ? client_request_failed(cli, id)
                : client_parse_response(cli, id, response, length, &consumed);
            if (scenario == 3 || scenario == 5) {
                assert(parsed == CLIENT_OK && consumed == length);
                parsed = client_request_failed(cli, id);
            }
            bool unavailable = scenario == 0 || scenario == 7;
            assert(parsed == (unavailable ? terminal : CLIENT_ERR));
            if (unavailable) {
                assert(consumed == length);
            }
            assert(!completions); // The file owner waits for staging cleanup on either status.
            drain(cli);
        }

        bool unavailable = scenario == 0 || scenario == 7 || scenario == 8;
        assert(completions == 1 && result == (unavailable ? completion : STORAGE_ERROR));
        assert(!downloaded.file && !downloaded.blobs);
        assert(!host.commits && !host.cached.bytes && !cli->fs.cache.entries.size);
        assert(!host.reads && !host.pauses && !host.resumes);
        assert(cli->net.states[id].state == CON_DEAD);
        if (unavailable) {
            assert(!host.aborts);
        }
        if (host.reject_close) {
            // Rejection leaves a session for the owner to close explicitly.
            assert(cli->fs.sessions[output].state == FS_IDLE);
            host.reject_close = false;
            filesystem_close(&cli->fs, output);
            drain(cli);
        }
        for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
            assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
        }
        destroy(cli);
    }
}

static void pending_then_stored(void) {
    Key key = {{13}};
    HashT hash;
    size_t size;
    uint8_t* bytes = ciphertext(&key, 87, &size, &hash);
    struct Client* cli = setup(size);

    uint8_t pending[BLOB_GET_RESPONSE_SIZE];
    marshal_blob_get_response(pending, BLOB_GET_PENDING);
    host.reply = pending;
    host.reply_size = sizeof(pending);
    ContextID id = start(cli, &key, &hash);
    assert(completions == 1 && result == STORAGE_PENDING);
    assert(cli->net.states[id].state == CON_DEAD && !cli->fs.active_count);
    assert(!downloaded.file && !downloaded.blobs);
    assert(!host.commits && !host.cached.bytes && !cli->fs.cache.entries.size);
    assert(!host.aborts);

    // A later lookup of the same owner/hash can download normally; pending caches nothing.
    size_t prefix = BLOB_GET_HEADER_SIZE;
    host.reply = malloc(prefix + size);
    assert(host.reply);
    host.reply_size = prefix + size;
    marshal_blob_get_header(host.reply, &hash, size);
    memcpy(host.reply + prefix, bytes, size);
    start(cli, &key, &hash);
    assert(completions == 2 && result == STORAGE_OK && host.requests == 2);
    assert(downloaded.file && downloaded.blob_count == 1 && downloaded.created_at == 42);
    assert(host.commits == 1 && file_cache_contains(&cli->fs.cache, &hash));
    assert(host.cached.size == 87 && host.cached.bytes[86] == 86);

    package_file_close(cli, &downloaded, ready, NULL);
    drain(cli);
    FileCacheEntry* entry = ht_lookup(&cli->fs.cache.entries, &hash);
    assert(entry && !entry->pins);
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    free(host.reply);
    free(bytes);
    destroy(cli);
}

static void post_opened(struct Client* cli, StorageID file, StorageResult status, void* context) {
    (void)cli;
    const PostOpen* operation = context;
    assert(!operation->request);
    completions++;
    output = file;
    result = status;
}

static void package_deleted(struct Client* cli, ContextID id, int status, void* context) {
    (void)cli;
    (void)id;
    assert(status == CLIENT_PARSE_DONE);
    *(bool*)context = true;
}

static void removed_post_lookup(void) {
    struct Client* cli = setup(1024);
    assert(new_keypair(&cli->keys) == 0);
    cli->logged_in = true;
    cli->account.data_key = (Key){{4}};

    const HashT feed_id = {{7}}, retained_label = {{0x5b}};
    Key package_key = {{13}};
    HashT hash;
    size_t size;
    uint8_t* ciphertext_bytes = ciphertext(&package_key, 87, &size, &hash);
    FeedDirectory directory = {.entries = malloc(sizeof(FeedDirectoryEntry)), .size = 1};
    assert(directory.entries);
    directory.entries[0] = (FeedDirectoryEntry){
        .id = feed_id, .first_page_number = 7, .current_page_number = 8,
    };
    assert(feed_collection_load(&cli->feeds, &directory) == FEED_DIRECTORY_OK);
    Feed* feed = &cli->feeds.items[0];
    FeedPage page = {0};
    assert(feed_page_init(&page, 7) == FEED_PAGE_OK);
    page.next_post_number = 41;
    uint8_t post[POST_SIZE] = {0};
    memcpy(post + POST_PACKAGE_HASH_OFFSET, hash.b, HASH_SIZE);
    memcpy(post + POST_PACKAGE_KEY_OFFSET, package_key.b, KEY_SIZE);
    memcpy(post + POST_PACKAGE_LABEL_OFFSET, package_label.b, HASH_SIZE);
    assert(feed_page_append_new_post(&page, post) == FEED_PAGE_OK);
    memcpy(post + POST_PACKAGE_LABEL_OFFSET, retained_label.b, HASH_SIZE);
    assert(feed_page_append_new_post(&page, post) == FEED_PAGE_OK);
    assert(feed_store_page(feed, &page) == FEED_PAGE_OK);

    PostOpen operation = {0};
    host.fail = FILE_OPEN;
    host.failure = STORAGE_NOT_FOUND;
    assert(post_open(cli, &operation, &feed_id, 7, 41, &downloaded, post_opened, &operation) == CLIENT_OK);
    drain(cli);
    assert(completions == 1 && result == STORAGE_ERROR && !host.requests);
    assert(feed_find_page(feed, 7)->size == 2);
    host.fail = FILE_NONE;

    uint8_t unavailable[BLOB_GET_RESPONSE_SIZE];
    marshal_blob_get_response(unavailable, BLOB_GET_PENDING);
    host.reply = unavailable;
    host.reply_size = sizeof(unavailable);
    assert(post_open(cli, &operation, &feed_id, 7, 41, &downloaded, post_opened, &operation) == CLIENT_OK);
    drain(cli);
    assert(completions == 2 && result == STORAGE_PENDING && !host.uploaded);
    assert(feed_find_page(feed, 7)->size == 2);

    bool deleted = false;
    ContextID id;
    assert(blob_delete(cli, &package_label, package_deleted, &deleted, &id) == CLIENT_OK);
    client_poll(cli);
    assert(deleted);
    marshal_blob_get_response(unavailable, BLOB_GET_NOT_FOUND);

    for (int attempt = 0; attempt < 2; attempt++) {
        assert(post_open(cli, &operation, &feed_id, 7, 41, &downloaded, post_opened, &operation)
               == CLIENT_OK);
        drain(cli);
        for (size_t turns = 0; !host.awaiting_put_reply; turns++) {
            assert(turns < 10);
            client_poll(cli);
        }
        assert(host.awaiting_put_reply == operation.request);
        assert(feed_find_page(feed, 7)->size == 2 && completions == (size_t)(2 + attempt));

        HashT page_label;
        feed_page_label(&page_label, &feed_id, 7);
        assert(hash_is_equal(&host.page_put.label, &page_label));
        uint8_t reply[BLOB_PUT_RESPONSE_SIZE];
        marshal_blob_put_response(reply, attempt ? BLOB_PUT_STORED : BLOB_PUT_REJECTED);
        uint64_t consumed;
        assert(client_parse_response(cli, operation.request, reply, sizeof(reply), &consumed)
               == (attempt ? CLIENT_PARSE_DONE : CLIENT_ERR));
        host.awaiting_put_reply = 0;
        assert(result == (attempt ? STORAGE_NOT_FOUND : STORAGE_ERROR) && !output);
    }

    // Both the live replacement and the encrypted upload contain only the surviving entry.
    const FeedPage* saved = feed_find_page(feed, 7);
    assert(saved->size == 1 && saved->next_post_number == 43 && post_get_number(saved->posts) == 42);
    assert(feed->current_page_number == 8);
    BlobCrypt crypt = {0};
    assert(decrypt_blob_header(&crypt, host.upload, ENCRYPTED_BLOB_HEADER_SIZE, &cli->account.data_key) == 0);
    uint32_t chunk_size = (uint32_t)(host.uploaded - ENCRYPTED_BLOB_HEADER_SIZE);
    Buffer plaintext = {host.upload + ENCRYPTED_BLOB_HEADER_SIZE, chunk_size, chunk_size};
    assert(decrypt_blob_chunk(&crypt, &plaintext, true) == 0);
    assert(parse_feed_page(&page, plaintext.b, plaintext.size, &feed_id) == FEED_PAGE_OK);
    assert(page.size == 1 && page.page_number == 7 && page.next_post_number == 43);
    assert(memcmp(page.posts, saved->posts, POST_SIZE) == 0);
    feed_page_destroy(&page);
    assert(post_open(cli, &operation, &feed_id, 7, 41, &downloaded, post_opened, &operation)
           == CLIENT_NOT_FOUND);

    host.get_label = retained_label;
    host.reply_size = BLOB_GET_HEADER_SIZE + size;
    host.reply = malloc(host.reply_size);
    assert(host.reply);
    marshal_blob_get_header(host.reply, &hash, size);
    memcpy(host.reply + BLOB_GET_HEADER_SIZE, ciphertext_bytes, size);
    assert(post_open(cli, &operation, &feed_id, 7, 42, &downloaded, post_opened, &operation) == CLIENT_OK);
    drain(cli);
    assert(completions == 5 && result == STORAGE_OK && output == downloaded.file);
    assert(downloaded.blob_count == 1 && downloaded.created_at == 42);
    package_file_close(cli, &downloaded, ready, NULL);
    drain(cli);
    free(ciphertext_bytes);
    free(host.reply);
    destroy(cli);
}

int main(void) {
    download(false);
    download(true);
    failures();
    unavailable_package(BLOB_GET_NOT_FOUND);
    unavailable_package(BLOB_GET_PENDING);
    pending_then_stored();
    removed_post_lookup();
    lost_cache_and_immediate_reply();
    package_access(true, 0);
    package_access(false, 0);
    package_access(true, 1);
    package_access(true, 2);
    package_access(false, 1);
    package_access(false, 2);
    package_failures();
    return 0;
}

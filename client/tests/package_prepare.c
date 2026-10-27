/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "package/package_prepare.h"
#include "package/package_codec.h"
#include "blob/blob_put.h"
#include "networking/context.h"
#include "crypto/encrypted_blob.h"
#include "sz_client/limits.h"
#include "sz_common/hash.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

typedef struct File {
    uint8_t* bytes;
    size_t size, capacity;
    bool exists;
} File;

static struct {
    File files[FS_SESSION_CAP]; // In-memory fake host only; production uses local files.
    FileCall pending, fail;
    StorageID id;
    Buffer* buffer;
    uint64_t offset;
    bool reject_close, wrong_length, short_read;
} host;

static struct {
    bool enabled, immediate_return, immediate_reply;
    StorageID file;
    Buffer* pending;
    Request request;
    Hasher hasher;
    size_t received, writes, ends, aborts;
    int response;
} transport;

typedef struct Completion {
    size_t calls;
    FileCall call;
    FileState state;
    StorageResult result;
    HashT hash;
    uint64_t size;
    bool canceled;
} Completion;

static void ready(struct Client* cli, StorageID id, void* context) {
    Completion* completion = context;
    FileSession* session = &cli->fs.sessions[id];
    completion->calls++;
    completion->call = session->call;
    completion->state = session->state;
    completion->result = session->result;
    completion->hash = session->name;
    completion->size = session->size;
    completion->canceled = session->canceled;
}

typedef struct UploadCompletion {
    StorageID file;
    Completion* owner;
    size_t calls;
    int result;
} UploadCompletion;

static void uploaded(struct Client* cli, ContextID id, int result, void* context) {
    UploadCompletion* completion = context;
    FileSession* file = &cli->fs.sessions[completion->file];
    assert(cli->net.states[id].state == CON_CLOSING);
    assert(file->state == FS_IDLE && !file->buffer);
    assert(file->on_ready == ready && file->context == completion->owner);
    completion->calls++;
    completion->result = result;
}

static int queue(StorageID id, FileCall call, Buffer* buffer) {
    assert(!host.pending && !host.buffer);
    host.pending = call;
    host.id = id;
    host.buffer = buffer;
    return CLIENT_OK;
}

int storage_open(struct Client* cli, StorageID id, StorageMode mode, const HashT* name) {
    (void)cli;
    assert(mode == STORAGE_CREATE && !name && !host.files[id].exists);
    return queue(id, FILE_OPEN, NULL);
}

int storage_write(struct Client* cli, StorageID id, Buffer* buffer) {
    (void)cli;
    assert(host.files[id].exists);
    assert(buffer->size <= CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD);
    return queue(id, FILE_WRITE, buffer);
}

int storage_read(struct Client* cli, StorageID id, uint64_t offset, Buffer* buffer) {
    (void)cli;
    assert(host.files[id].exists && buffer->size <= CRYPT_RECORD_MAX);
    host.offset = offset;
    return queue(id, FILE_READ, buffer);
}

int storage_seal(struct Client* cli, StorageID id) {
    (void)cli;
    return queue(id, FILE_SEAL, NULL);
}

int storage_close(struct Client* cli, StorageID id) {
    (void)cli;
    if (host.reject_close) {
        return CLIENT_ERR;
    }
    return queue(id, FILE_CLOSE, NULL);
}

int storage_commit(struct Client* cli, StorageID id, const HashT* name) {
    (void)cli;
    (void)id;
    (void)name;
    assert(!"Preparation must not publish a plaintext cache entry");
    return CLIENT_ERR;
}

int storage_remove(struct Client* cli, StorageID id, const HashT* name) {
    (void)cli;
    (void)id;
    (void)name;
    assert(!"Preparation does not evict cached files");
    return CLIENT_ERR;
}

// The fake host retains buffers until this explicit, later completion.
static void complete(struct Client* cli) {
    FileCall call = host.pending;
    StorageID id = host.id;
    File* file = &host.files[id];
    Buffer* buffer = host.buffer;
    StorageResult result = host.fail == call ? STORAGE_FULL : STORAGE_OK;
    host.pending = FILE_NONE;
    host.buffer = NULL;

    switch (call) {
        case FILE_OPEN:
            file->exists = result == STORAGE_OK;
            client_storage_ready(cli, id, result, 0);
            break;
        case FILE_WRITE:
            if (result == STORAGE_OK) {
                size_t needed = file->size + buffer->size;
                if (needed > file->capacity) {
                    file->bytes = realloc(file->bytes, needed);
                    assert(file->bytes);
                    file->capacity = needed;
                }
                memcpy(file->bytes + file->size, buffer->b, buffer->size);
                file->size = needed;
            }
            client_storage_buffer_ready(cli, id, buffer, result);
            break;
        case FILE_SEAL:
            client_storage_ready(cli, id, result, file->size + host.wrong_length);
            break;
        case FILE_READ: {
            assert(host.offset <= file->size);
            size_t take = file->size - host.offset;
            if (take > buffer->size) {
                take = buffer->size;
            }
            if (host.short_read && take) {
                take--;
            }
            memcpy(buffer->b, file->bytes + host.offset, take);
            buffer->size = (uint32_t)take;
            client_storage_buffer_ready(cli, id, buffer, result);
            break;
        }
        case FILE_CLOSE:
            free(file->bytes);
            *file = (File){0};
            client_storage_finished(cli, id, result);
            break;
        default:
            assert(!"Unexpected host call");
    }
}

static struct Client* setup(void) {
    assert(!host.pending);
    for (size_t i = 1; i < FS_SESSION_CAP; i++) {
        assert(!host.files[i].exists && !host.files[i].bytes);
    }
    memset(&host, 0, sizeof(host));
    memset(&transport, 0, sizeof(transport));
    struct Client* cli = init_client(1024);
    assert(cli);
    return cli;
}

static void drive(struct Client* cli, Completion* completion) {
    for (size_t turns = 0; !completion->calls; turns++) {
        assert(turns < 100 && (host.pending || filesystem_has_work(&cli->fs)));
        if (host.pending) {
            complete(cli);
        }
        client_poll(cli);
    }
}

// Construct the plaintext source with bounded writes, never a complete Package allocation.
static StorageID source_file(struct Client* cli, size_t payload, Completion* completion) {
    StorageID id = filesystem_open(&cli->fs, STORAGE_CREATE, NULL, ready, completion);
    assert(id);
    complete(cli);
    client_poll(cli);

    // One-blob package: version, count, creation time, one size, then payload bytes.
    uint8_t header[PACKAGE_HEADER_SIZE + 8] = {0, 1, 0, 0, 0, 1};
    uint64_t size = payload;
    for (size_t i = sizeof(header); i > PACKAGE_HEADER_SIZE; size >>= 8) {
        header[--i] = (uint8_t)size;
    }
    Buffer buffer = {.b = header, .cap = sizeof(header), .size = sizeof(header)};
    filesystem_write(&cli->fs, id, &buffer);
    complete(cli);
    client_poll(cli);

    uint8_t bytes[4096];
    buffer.b = bytes;
    buffer.cap = sizeof(bytes);
    for (size_t offset = 0; offset < payload;) {
        size_t take = payload - offset;
        if (take > sizeof(bytes)) {
            take = sizeof(bytes);
        }
        for (size_t i = 0; i < take; i++) {
            bytes[i] = (uint8_t)(offset + i);
        }
        buffer.size = (uint32_t)take;
        filesystem_write(&cli->fs, id, &buffer);
        complete(cli);
        client_poll(cli);
        offset += take;
    }

    filesystem_seal(&cli->fs, id);
    complete(cli);
    client_poll(cli);
    assert(cli->fs.sessions[id].readable);
    return id;
}

static void close_file(struct Client* cli, StorageID id) {
    filesystem_close(&cli->fs, id);
    complete(cli);
    client_poll(cli);
}

static void verify(const File* plaintext, StorageID output, const Key* key, Completion* completion) {
    File* ciphertext = &host.files[output];
    Hasher hasher = new_hasher();
    hash_update(&hasher, ciphertext->bytes, ciphertext->size);
    HashT actual = hash_finalize(&hasher);
    assert(hash_is_equal(&actual, &completion->hash));
    assert(completion->size == ciphertext->size);

    BlobCrypt decryptor;
    assert(decrypt_blob_header(
        &decryptor, ciphertext->bytes, ENCRYPTED_BLOB_HEADER_SIZE, key
    ) == 0);
    uint8_t scratch[CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD];
    size_t offset = ENCRYPTED_BLOB_HEADER_SIZE, decoded = 0;
    while (offset < ciphertext->size) {
        uint32_t length = 0;
        for (size_t i = 0; i < 4; i++) {
            length = (length << 8) | ciphertext->bytes[offset + i];
        }
        size_t framed = 4 + length;
        assert(framed <= sizeof(scratch) && framed <= ciphertext->size - offset);
        memcpy(scratch, ciphertext->bytes + offset, framed);
        bool final = offset + framed == ciphertext->size;
        Buffer chunk = {.b = scratch, .cap = sizeof(scratch), .size = (uint32_t)framed};
        assert(decrypt_blob_chunk(&decryptor, &chunk, final) == 0);
        assert(chunk.size <= plaintext->size - decoded);
        assert(memcmp(chunk.b, plaintext->bytes + decoded, chunk.size) == 0);
        decoded += chunk.size;
        offset += framed;
    }
    assert(decoded == plaintext->size);
}

static void round_trip(size_t size) {
    struct Client* cli = setup();
    Completion source_completion = {0}, completion = {0};
    StorageID source = source_file(cli, size, &source_completion);
    size_t source_calls = source_completion.calls;
    File plaintext = {.size = host.files[source].size};
    plaintext.bytes = malloc(plaintext.size);
    assert(plaintext.bytes);
    memcpy(plaintext.bytes, host.files[source].bytes, plaintext.size);
    Key key = {{7}};
    StorageID output;
    size_t available = cli->pool.buckets[2].available;
    assert(package_prepare(cli, source, &key, ready, &completion, &output) == CLIENT_OK);
    assert(cli->pool.buckets[2].available == available - 1);
    assert(client_poll(cli) && !completion.calls && host.pending == FILE_OPEN);
    drive(cli, &completion);
    assert(completion.result == STORAGE_OK && completion.call == FILE_SEAL);
    assert(completion.state == FS_IDLE && cli->fs.sessions[output].readable);
    assert(cli->pool.buckets[2].available == available && source_completion.calls == source_calls);
    assert(cli->fs.sessions[source].state == FS_FREE && !host.files[source].exists);
    assert(!cli->fs.cache.entries.size && !cli->fs.cache.bytes);
    verify(&plaintext, output, &key, &completion);
    free(plaintext.bytes);

    // The prepared ciphertext retains its owner's callback for subsequent reads/close.
    uint8_t bytes[5];
    Buffer buffer = {.b = bytes, .cap = sizeof(bytes), .size = sizeof(bytes)};
    filesystem_read(&cli->fs, output, 0, &buffer);
    complete(cli);
    client_poll(cli);
    assert(completion.calls == 2 && completion.call == FILE_READ);
    assert(memcmp(bytes, host.files[output].bytes, sizeof(bytes)) == 0);
    close_file(cli, output);
    assert(completion.calls == 3 && source_completion.calls == source_calls);
    assert(!cli->fs.active_count);
    destroy_client(cli);
}

static void failures_and_cancellation(void) {
    for (size_t scenario = 0; scenario < 14; scenario++) {
        struct Client* cli = setup();
        Completion source_completion = {0}, completion = {0};
        StorageID source = source_file(cli, 1, &source_completion);
        Key key = {{9}};
        StorageID output;
        size_t available = cli->pool.buckets[2].available;
        assert(package_prepare(cli, source, &key, ready, &completion, &output) == CLIENT_OK);

        switch (scenario) {
            case 0: host.fail = FILE_OPEN; break;
            case 1: host.fail = FILE_WRITE; break;
            case 2: host.fail = FILE_SEAL; break;
            case 3: host.wrong_length = true; break;
            case 4: host.short_read = true; break;
            case 5:
                complete(cli);
                client_poll(cli);
                assert(host.pending == FILE_WRITE && host.buffer);
                assert(package_prepare_cancel(cli, output) == CLIENT_OK);
                assert(host.buffer && cli->pool.buckets[2].available == available - 1);
                break;
            case 6:
                host.fail = FILE_WRITE;
                host.reject_close = true;
                break;
            case 7:
                assert(package_prepare_cancel(cli, output) == CLIENT_OK);
                break;
            case 8:
            case 9:
                for (size_t turns = 0;
                     host.pending != (scenario == 8 ? FILE_SEAL : FILE_READ); turns++) {
                    assert(turns < 10);
                    complete(cli);
                    client_poll(cli);
                }
                assert(package_prepare_cancel(cli, output) == CLIENT_OK);
                assert(cli->pool.buckets[2].available == available - 1);
                break;
            case 10: host.fail = FILE_READ; break;
            case 11: host.fail = FILE_CLOSE; break;
            case 12:
                while (host.pending != FILE_CLOSE) {
                    complete(cli);
                    client_poll(cli);
                }
                assert(package_prepare_cancel(cli, output) == CLIENT_OK);
                break;
            case 13:
                while (host.pending != FILE_SEAL) {
                    complete(cli);
                    client_poll(cli);
                }
                host.reject_close = true;
                break;
        }

        drive(cli, &completion);
        assert(completion.result != STORAGE_OK);
        assert(cli->pool.buckets[2].available == available);
        bool consumed = scenario == 11 || scenario == 12;
        if (consumed) {
            assert(cli->fs.sessions[source].state == FS_FREE && !host.files[source].exists);
        } else {
            assert(cli->fs.sessions[source].on_ready == ready);
            assert(cli->fs.sessions[source].context == &source_completion);
            assert(cli->fs.sessions[source].state == FS_IDLE && host.files[source].exists);
        }
        if (scenario == 0 || scenario == 1 || scenario == 2 || scenario == 6 ||
            scenario == 10 || scenario == 11) {
            assert(completion.result == STORAGE_FULL);
        }
        if (scenario == 5 || scenario == 7 || scenario == 8 || scenario == 9 || scenario == 12) {
            assert(completion.canceled);
        }
        if (scenario == 6 || scenario == 13) {
            assert(host.files[output].exists && completion.state == FS_IDLE);
            host.reject_close = false;
            close_file(cli, output);
            assert(completion.calls == 2);
        }
        assert(!host.files[output].exists && cli->fs.active_count == !consumed);
        host.fail = FILE_NONE;
        if (!consumed) {
            close_file(cli, source);
        }
        assert(!cli->fs.active_count && !cli->fs.cache.entries.size);
        destroy_client(cli);
    }
}

static void invalid_source(void) {
    struct Client* cli = setup();
    Completion completion = {0};
    StorageID source = source_file(cli, 1, &completion);
    Key key = {{1}};
    StorageID output = 77;
    uint64_t size = cli->fs.sessions[source].size;
    uint64_t invalid[] = {0, SZ_PACKAGE_CIPHERTEXT_MAX, UINT64_MAX};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        cli->fs.sessions[source].size = invalid[i];
        assert(package_prepare(cli, source, &key, ready, &completion, &output) == CLIENT_ERR);
        assert(output == 77 && !host.pending && cli->fs.sessions[source].on_ready == ready);
    }
    cli->fs.sessions[source].size = size;
    close_file(cli, source);
    destroy_client(cli);
}

static StorageID prepared_file(struct Client* cli, StorageID source, Completion* completion) {
    Key key = {{7}};
    StorageID file;
    assert(package_prepare(cli, source, &key, ready, completion, &file) == CLIENT_OK);
    drive(cli, completion);
    assert(completion->result == STORAGE_OK);

    uint8_t seed[32] = {5};
    assert(crypto_sign_seed_keypair(cli->keys.pub.b, cli->keys.priv.b, seed) == 0);
    cli->logged_in = true;
    transport.enabled = true;
    transport.file = file;
    return file;
}

static int upload_reply(struct Client* cli, ContextID id) {
    uint8_t bytes[BLOB_PUT_RESPONSE_SIZE];
    assert(marshal_blob_put_response(bytes, BLOB_PUT_STORED) == sizeof(bytes));
    return test_parse_response(cli, id, bytes, sizeof(bytes));
}

static void return_send_buffer(struct Client* cli) {
    Buffer* buffer = transport.pending;
    transport.pending = NULL;
    client_return_buffer(cli, buffer);
}

static void upload_file(bool inline_callbacks) {
    struct Client* cli = setup();
    Completion source_completion = {0}, completion = {0};
    StorageID source = source_file(cli, 2 * CRYPT_RECORD_MAX + 7, &source_completion);
    StorageID file = prepared_file(cli, source, &completion);
    transport.immediate_return = transport.immediate_reply = inline_callbacks;
    ContextID id;
    assert(blob_put_file(cli, &completion.hash, file, &completion.hash, &id) == CLIENT_OK);
    UploadCompletion upload = {.file = file, .owner = &completion};
    blob_put_on_complete(cli, id, uploaded, &upload);

    for (size_t turns = 0; cli->net.states[id].state == CON_SENDING; turns++) {
        assert(turns < 30);
        if (transport.pending) {
            size_t writes = transport.writes;
            client_poll(cli);
            assert(transport.writes == writes && !host.pending);
            return_send_buffer(cli);
        }
        if (host.pending) {
            assert(host.pending == FILE_READ && host.buffer == &cli->net.send_buffers[id]);
            assert(cli->net.states[id].send_owner == BUFFER_FILESYSTEM);
            size_t writes = transport.writes;
            client_poll(cli);
            assert(transport.writes == writes); // A pending file read blocks the sender.
            complete(cli);
        }
        client_poll(cli);
    }
    assert(transport.ends == 1 && transport.received == host.files[file].size);
    if (!inline_callbacks) {
        assert(upload_reply(cli, id) == CLIENT_PARSE_DONE);
        assert(cli->net.states[id].state == CON_CLOSING && transport.pending);
        return_send_buffer(cli);
    } else {
        assert(transport.response == CLIENT_PARSE_DONE);
    }
    assert(cli->net.states[id].state == CON_DEAD && !transport.aborts);
    assert(upload.calls == 1 && upload.result == CLIENT_PARSE_DONE);
    assert(cli->fs.sessions[file].on_ready == ready && cli->fs.sessions[file].context == &completion);
    close_file(cli, file);
    assert(cli->fs.sessions[source].state == FS_FREE);
    destroy_client(cli);
}

static void canceled_or_failed_file_read(void) {
    for (size_t scenario = 0; scenario < 4; scenario++) {
        struct Client* cli = setup();
        Completion source_completion = {0}, completion = {0};
        StorageID source = source_file(cli, 100, &source_completion);
        StorageID file = prepared_file(cli, source, &completion);
        transport.immediate_return = true;
        ContextID id;
        assert(blob_put_file(cli, &completion.hash, file, &completion.hash, &id) == CLIENT_OK);
        UploadCompletion upload = {.file = file, .owner = &completion};
        blob_put_on_complete(cli, id, uploaded, &upload);
        client_poll(cli); // Header is sent and returned immediately.
        client_poll(cli); // Source read now owns the network buffer.
        assert(host.pending == FILE_READ && cli->net.states[id].send_owner == BUFFER_FILESYSTEM);
        Buffer retained = cli->net.send_buffers[id];

        if (scenario == 0) {
            assert(client_cancel_request(cli, id) == CLIENT_OK);
        } else if (scenario == 1) {
            assert(client_request_failed(cli, id) == CLIENT_ERR);
        } else if (scenario == 2) {
            host.short_read = true;
        } else {
            host.fail = FILE_READ;
        }
        if (scenario < 2) {
            assert(!upload.calls); // The read still owns the buffer and callback state.
            assert(cli->net.states[id].state == CON_CLOSING && cli->net.states[id].context);
            assert(cli->net.send_buffers[id].b == retained.b);
            ContextID other = networker_new_context(&cli->net);
            assert(other != id); // Cancellation cannot recycle a filesystem-owned descriptor.
            networker_close_context(&cli->net, other);
        }

        complete(cli);
        client_poll(cli);
        assert(cli->net.states[id].state == CON_DEAD);
        assert(upload.calls == 1 && upload.result == CLIENT_ERR);
        assert(!cli->net.send_buffers[id].b && !cli->net.send_head);
        assert(transport.writes == 1 && !transport.ends);
        assert(transport.aborts == (scenario == 1 ? 0 : 1));
        assert(cli->fs.sessions[file].on_ready == ready);
        host.fail = FILE_NONE;
        close_file(cli, file);
        assert(cli->fs.sessions[source].state == FS_FREE);
        destroy_client(cli);
    }
}

static void cancel_retained_upload_buffer(void) {
    struct Client* cli = setup();
    Completion source_completion = {0}, completion = {0};
    StorageID source = source_file(cli, 100, &source_completion);
    StorageID file = prepared_file(cli, source, &completion);
    ContextID id;
    assert(blob_put_file(cli, &completion.hash, file, &completion.hash, &id) == CLIENT_OK);
    client_poll(cli);
    assert(transport.pending);
    assert(client_cancel_request(cli, id) == CLIENT_OK);
    assert(cli->net.states[id].state == CON_CLOSING && !cli->net.states[id].context);
    assert(cli->fs.sessions[file].on_ready == ready);

    // No file read is pending: files may close while transport still retains its header copy.
    close_file(cli, file);
    assert(cli->fs.sessions[source].state == FS_FREE);
    assert(transport.pending && cli->net.send_buffers[id].b);
    return_send_buffer(cli);
    assert(cli->net.states[id].state == CON_DEAD && !cli->net.send_buffers[id].b);
    destroy_client(cli);
}

int main(void) {
    round_trip(0);
    round_trip(100);
    round_trip(CRYPT_RECORD_MAX - (PACKAGE_HEADER_SIZE + 8));
    round_trip(CRYPT_RECORD_MAX - (PACKAGE_HEADER_SIZE + 8) + 1);
    round_trip(3 * CRYPT_RECORD_MAX + 17);
    failures_and_cancellation();
    invalid_source();
    upload_file(false);
    upload_file(true);
    canceled_or_failed_file_read();
    cancel_retained_upload_buffer();
    return 0;
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    assert(transport.enabled && !transport.writes);
    transport.hasher = new_hasher();
    return CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(transport.enabled && !transport.pending);
    assert(buffer == &cli->net.send_buffers[id] && cli->net.states[id].send_owner == BUFFER_TRANSPORT);
    if (!transport.writes) {
        assert(parse_request(&transport.request, buffer->b, buffer->size) == 0);
        assert(transport.request.kind == REQUEST_BLOB_PUT && verify_blob_request_signature(&transport.request));
        assert(transport.request.data.blob.ciphertext_size == host.files[transport.file].size);
        assert(hash_is_equal(
            &transport.request.data.blob.ciphertext_hash, &cli->fs.sessions[transport.file].name
        ));
    } else {
        File* file = &host.files[transport.file];
        assert(buffer->size <= CRYPT_RECORD_MAX && buffer->size <= file->size - transport.received);
        assert(memcmp(buffer->b, file->bytes + transport.received, buffer->size) == 0);
        hash_update(&transport.hasher, buffer->b, buffer->size);
        transport.received += buffer->size;
    }
    transport.writes++;
    if (transport.immediate_return) {
        client_return_buffer(cli, buffer);
    } else {
        transport.pending = buffer;
    }
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    assert(transport.received == host.files[transport.file].size);
    HashT hash = hash_finalize(&transport.hasher);
    assert(hash_is_equal(&hash, &transport.request.data.blob.ciphertext_hash));
    transport.ends++;
    if (transport.immediate_reply) {
        transport.response = upload_reply(cli, id);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    transport.aborts++;
}

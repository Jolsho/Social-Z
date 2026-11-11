/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "feed/recipient_page_requests.h"
#include "blob/blob_put.h"
#include "crypto/encrypted_blob.h"
#include "networking/context.h"
#include "sz_common/hash.h"
#include <sodium.h>
#include <stdlib.h>

static const HashT feed_id = {{7}};
static const Key data_key = {{9}};
typedef struct Host {
    Request request;
    Buffer* pending;
    Buffer ciphertext;
    bool ended, reject_begin;
    int completion;
    uint64_t expected_page;
    size_t requests, callbacks;
    bool return_immediately;
    int (*reply)(struct Client*, ContextID);
} Host;
static Host host;

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    assert(!host.pending);
    host.requests++;
    host.request = (Request){0};
    host.ended = false;
    return host.reject_begin ? CLIENT_ERR : CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(!host.pending && buffer == &cli->net.send_buffers[id]);
    if (!host.request.kind) {
        assert(parse_request(&host.request, buffer->b, buffer->size) == 0);
        assert(memcmp(host.request.data.blob.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);

        // Calculate the label independently of recipient_page_label, including byte order and no NUL.
        Hasher hasher = new_hasher();
        hash_update(&hasher, (const uint8_t*)"sz/recipient-page", 17);
        hash_update(&hasher, feed_id.b, HASH_SIZE);
        uint8_t index[8] = {0};
        for (size_t i = 0; i < 8; i++) {
            index[7 - i] = (uint8_t)(host.expected_page >> (8 * i));
        }
        hash_update(&hasher, index, sizeof(index));
        HashT label = hash_finalize(&hasher);
        assert(hash_is_equal(&label, &host.request.data.blob.label));

        if (host.request.kind == REQUEST_BLOB_PUT) {
            assert(verify_blob_request_signature(&host.request));
            host.ciphertext.cap = (uint32_t)host.request.data.blob.ciphertext_size;
            host.ciphertext.b = malloc(host.ciphertext.cap);
            assert(host.ciphertext.b);
        } else {
            assert(host.request.kind == REQUEST_BLOB_GET);
        }
    } else {
        assert(host.request.kind == REQUEST_BLOB_PUT);
        assert(buffer->size <= host.ciphertext.cap - host.ciphertext.size);
        memcpy(host.ciphertext.b + host.ciphertext.size, buffer->b, buffer->size);
        host.ciphertext.size += buffer->size;
    }
    if (host.return_immediately) {
        client_return_buffer(cli, buffer);
    } else {
        host.pending = buffer;
    }
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
    host.ended = true;
    if (host.reply) {
        host.reply(cli, id);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

static void return_pending(struct Client* cli) {
    if (host.pending) {
        Buffer* buffer = host.pending;
        host.pending = NULL;
        client_return_buffer(cli, buffer);
    }
}

static struct Client* setup(void) {
    host = (Host){.expected_page = 7};
    struct Client* cli = init_client(0);
    uint8_t seed[32] = {1};
    assert(cli && crypto_sign_seed_keypair(cli->keys.pub.b, cli->keys.priv.b, seed) == 0);
    cli->logged_in = true;
    cli->account.data_key = data_key;
    return cli;
}

static HashT ciphertext_hash(const Buffer* wire) {
    Hasher hasher = new_hasher();
    hash_update(&hasher, wire->b, wire->size);
    return hash_finalize(&hasher);
}

static int deliver_slice(
    struct Client* cli, ContextID id, const Buffer* wire, const HashT* hash,
    size_t offset, size_t size
) {
    uint8_t* bytes = malloc(HASH_SIZE + 8 + size);
    assert(bytes);
    memcpy(bytes, hash->b, HASH_SIZE);
    size_t prefix = HASH_SIZE;
    if (!offset) {
        uint64_t total = wire->size;
        memcpy(bytes + prefix, &total, sizeof(total));
        prefix += sizeof(total);
    }
    memcpy(bytes + prefix, wire->b + offset, size);
    int result = test_parse_response(cli, id, bytes, prefix + size);
    memset(bytes, 0xa5, prefix + size); // Response memory is borrowed only during the call.
    free(bytes);
    return result;
}

static void finish_request(struct Client* cli, ContextID id) {
    assert(!cli->net.states[id].context);
    return_pending(cli);
    assert(cli->net.states[id].state == CON_DEAD);
}

static void upload_complete(struct Client* cli, ContextID id, int result, void* context) {
    (void)cli;
    (void)id;
    assert(context == &host && !host.completion);
    host.completion = result;
}

static void upload_and_load(uint32_t count, size_t fragment, int failure) {
    struct Client* cli = setup();
    Perm* permissions = calloc(count ? count : 1, sizeof(Perm));
    assert(permissions);
    for (size_t i = 0; i < count; i++) {
        permissions[i] = (Perm){.giver = {{3}}, .recipient = cli->keys.pub,
            .kind = PERMISSION_FEED, .nonce = {{(uint8_t)i}}};
    }
    FeedRecipient recipient = {.public_key = {{3}},
        .permissions = permissions, .permission_count = count};
    RecipientPage source = {.feed_id = feed_id, .page_number = 7,
        .recipients = &recipient, .size = count ? 1 : 0};
    size_t plaintext_size = recipient_page_size(&source);
    host.reject_begin = failure == 1;
    ContextID id;
    assert(recipient_page_put(cli, &source, &id) == CLIENT_OK);
    blob_put_on_complete(cli, id, upload_complete, &host);
    permissions[0].nonce.b[0] = 99;
    source.page_number = 99;
    free(permissions); // Neither the upload nor its callback may retain the input records.

    for (size_t step = 0; step < 20 && !host.ended && !host.completion; step++) {
        client_poll(cli);
        if (failure == 2 && host.pending) {
            assert(client_cancel_request(cli, id) == CLIENT_OK);
        }
        return_pending(cli);
    }
    if (!failure || failure == 3) {
        assert(host.ended && host.ciphertext.size == encrypted_blob_size(plaintext_size));
        HashT hash = ciphertext_hash(&host.ciphertext);
        assert(hash_is_equal(&hash, &host.request.data.blob.ciphertext_hash));
        uint8_t reply[BLOB_PUT_RESPONSE_SIZE];
        marshal_blob_put_response(reply, failure ? BLOB_PUT_REJECTED : BLOB_PUT_STORED);
        assert(test_parse_response(cli, id, reply, sizeof(reply)) ==
               (failure ? CLIENT_ERR : CLIENT_PARSE_DONE));
    }
    assert(host.completion == (failure ? CLIENT_ERR : CLIENT_PARSE_DONE));
    finish_request(cli, id);
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }

    Buffer wire = host.ciphertext;
    host = (Host){.expected_page = 7};
    if (!failure) {
        RecipientPage destination = {0};
        HashT expected_feed = feed_id;
        assert(recipient_page_get(cli, &expected_feed, 7, &destination, &id) == CLIENT_OK);
        expected_feed.b[0] = 99; // GET also copies its identity before returning.
        HashT hash = ciphertext_hash(&wire);
        for (size_t offset = 0; offset < wire.size;) {
            size_t take = wire.size - offset;
            if (take > fragment) {
                take = fragment;
            }
            int result = deliver_slice(cli, id, &wire, &hash, offset, take);
            offset += take;
            assert(result == (offset == wire.size ? CLIENT_PARSE_DONE : CLIENT_OK));
            assert(destination.size == (offset == wire.size && count ? 1 : 0));
        }
        assert(destination.page_number == 7);
        if (count) {
            assert(destination.recipients[0].permission_count == count);
            assert(destination.permission_storage[0].nonce.b[0] == 0);
        }
        finish_request(cli, id);

        host = (Host){.expected_page = 7};
        assert(recipient_page_get(cli, &feed_id, 7, &destination, &id) == CLIENT_OK);
        assert(test_parse_response(cli, id, hash.b, HASH_SIZE) == CLIENT_PARSE_DONE);
        assert(destination.size == (count ? 1 : 0));
        finish_request(cli, id);
        recipient_page_destroy(&destination);
    }
    free(wire.b);
    destroy_client(cli);
}

static void failed_loads(void) {
    for (int failure = 0; failure < 9; failure++) {
        struct Client* cli = setup();
        uint32_t count = failure == 4 ? 300 : 1;
        Perm* permissions = calloc(count, sizeof(Perm));
        assert(permissions);
        for (size_t i = 0; i < count; i++) {
            permissions[i] = (Perm){.giver = {{3}}, .recipient = cli->keys.pub, .kind = PERMISSION_FEED};
        }
        FeedRecipient recipient = {.public_key = {{3}},
            .permissions = permissions, .permission_count = count};
        RecipientPage source = {.feed_id = feed_id, .page_number = 7,
            .recipients = &recipient, .size = 1};
        Buffer wire = {.cap = (uint32_t)encrypted_blob_size(recipient_page_size(&source))};
        wire.b = malloc(wire.cap);
        assert(wire.b);
        size_t size;
        assert(marshal_recipient_page(wire.b, wire.cap, &size, &source) == 0);

        RecipientPage destination = {0};
        assert(parse_recipient_page(&destination, wire.b, size, &feed_id, &cli->keys.pub) == 0);
        FeedRecipient* original = destination.recipients;
        if (failure == 1 || failure == 2) {
            wire.b[failure == 1 ? 16 : 1] ^= 1; // Authenticated wrong feed or malformed record.
        }
        wire.size = (uint32_t)size;
        HashT hash;
        assert(blob_encrypt_in_place(&wire, &data_key, &hash) == CLIENT_OK);
        if (failure == 3) {
            cli->account.data_key.b[0] ^= 1;
        } else if (failure == 4) {
            hash.b[0] ^= 1;
        } else if (failure == 8) {
            wire.b[wire.size - 1] ^= 1;
            hash = ciphertext_hash(&wire); // Valid whole hash, invalid authentication tag.
        }

        host.expected_page = failure == 0 ? 8 : failure == 5 ? 0 : 7;
        ContextID id;
        assert(recipient_page_get(cli, &feed_id, host.expected_page, &destination, &id) == CLIENT_OK);
        if (failure == 5) {
            uint8_t missing[BLOB_GET_RESPONSE_SIZE];
            marshal_blob_get_response(missing, BLOB_GET_NOT_FOUND);
            assert(test_parse_response(cli, id, missing, sizeof(missing)) == CLIENT_NOT_FOUND);
        } else if (failure == 6) {
            assert(deliver_slice(cli, id, &wire, &hash, 0, 1) == CLIENT_OK);
            assert(client_cancel_request(cli, id) == CLIENT_OK);
            assert(!cli->blob_store.table.size);
        } else if (failure == 7) {
            assert(client_request_failed(cli, id) == CLIENT_ERR);
        } else {
            size_t first = failure == 4 ? wire.size - 1 : wire.size;
            int result = deliver_slice(cli, id, &wire, &hash, 0, first);
            if (failure == 4) {
                assert(result == CLIENT_OK && destination.recipients == original);
                result = deliver_slice(cli, id, &wire, &hash, first, 1);
            }
            assert(result == CLIENT_ERR);
        }
        assert(destination.recipients == original && destination.size == 1);
        finish_request(cli, id);
        recipient_page_destroy(&destination);
        free(wire.b);
        free(permissions);
        destroy_client(cli);
    }
}

static Buffer range_page(struct Client* cli, uint64_t number) {
    uint32_t count = number == 3 ? 300 : 1;
    Perm* permissions = calloc(count, sizeof(Perm));
    assert(permissions);
    for (size_t i = 0; i < count; i++) {
        permissions[i] = (Perm){.giver = {{3}}, .recipient = cli->keys.pub,
            .kind = PERMISSION_FEED, .nonce = {{(uint8_t)number, (uint8_t)i}}};
    }
    FeedRecipient recipient = {.public_key = {{3}},
        .permissions = permissions, .permission_count = count};
    RecipientPage page = {.feed_id = feed_id, .page_number = number,
        .recipients = &recipient, .size = 1};
    Buffer wire = {.cap = (uint32_t)encrypted_blob_size(recipient_page_size(&page))};
    wire.b = malloc(wire.cap);
    assert(wire.b);
    size_t size;
    assert(marshal_recipient_page(wire.b, wire.cap, &size, &page) == 0);
    wire.size = (uint32_t)size;
    HashT hash;
    assert(blob_encrypt_in_place(&wire, &data_key, &hash) == CLIENT_OK);
    free(permissions);
    return wire;
}

static void list_ready(struct Client* cli, ContextID id, int result, void* context) {
    assert(context == &host && !host.callbacks);
    assert(cli->net.states[id].state == CON_CLOSING);
    host.callbacks++;
    host.completion = result;
}

static void range_load(void) {
    struct Client* cli = setup();
    FeedDirectory directory = {.entries = calloc(1, sizeof(FeedDirectoryEntry)), .size = 1};
    assert(directory.entries);
    directory.entries[0] = (FeedDirectoryEntry){.id = feed_id,
        .first_recipient_page = 2, .current_recipient_page = 4};
    assert(feed_collection_load(&cli->feeds, &directory) == 0);
    RecipientList* destination = &cli->feeds.items[0].recipients;
    destination->pages = calloc(1, sizeof(RecipientPage));
    assert(destination->pages);
    destination->size = 1;
    destination->pages[0].page_number = 99;
    RecipientPage* original = destination->pages;

    FeedDirectoryEntry metadata = cli->feeds.directory.entries[0];
    ContextID id;
    assert(recipient_list_get(cli, &metadata, destination, list_ready, &host, &id) == CLIENT_OK);
    metadata.id.b[0] = 99;
    metadata.current_recipient_page = 99;
    assert(!host.requests); // The range is queued; the first GET starts on poll.

    for (uint64_t number = 2; number <= 4; number++) {
        host.expected_page = number;
        client_poll(cli);
        assert(host.requests == number - 1 && host.request.kind == REQUEST_BLOB_GET);
        Buffer wire = range_page(cli, number);
        HashT hash = ciphertext_hash(&wire);
        for (size_t offset = 0; offset < wire.size;) {
            size_t take = wire.size - offset;
            if (take > 997) {
                take = 997;
            }
            int result = deliver_slice(cli, id, &wire, &hash, offset, take);
            offset += take;
            assert(result == (offset == wire.size ? CLIENT_PARSE_DONE : CLIENT_OK));
            if (offset < wire.size || number < 4) {
                assert(destination->pages == original && destination->size == 1 && !host.callbacks);
            }
        }
        free(wire.b);

        if (number < 4) {
            client_poll(cli);
            assert(host.requests == number - 1); // The next GET waits for the old send buffer.
            return_pending(cli);
        }
    }
    assert(host.callbacks == 1 && host.completion == CLIENT_PARSE_DONE && destination->size == 3);
    assert(destination->pages != original);
    for (size_t i = 0; i < 3; i++) {
        RecipientPage* page = &destination->pages[i];
        assert(page->page_number == i + 2 && page->size == 1);
        assert(page->recipients[0].public_key.b[0] == 3); // One peer continues across all pages.
        assert(page->recipients[0].permission_count == (i == 1 ? 300 : 1));
    }
    finish_request(cli, id);
    destroy_client(cli); // Feed destruction owns and releases every recipient page.
}

static void failed_range_loads(void) {
    for (int failure = 0; failure < 6; failure++) {
        struct Client* cli = setup();
        RecipientList destination = {.pages = calloc(1, sizeof(RecipientPage)), .size = 1};
        assert(destination.pages);
        destination.pages[0].page_number = 99;
        RecipientPage* original = destination.pages;
        FeedDirectoryEntry metadata = {.id = feed_id,
            .first_recipient_page = 2, .current_recipient_page = 4};
        ContextID id;
        assert(recipient_list_get(cli, &metadata, &destination, list_ready, &host, &id) == CLIENT_OK);
        host.expected_page = 2;
        client_poll(cli);
        Buffer wire = range_page(cli, 2);
        HashT hash = ciphertext_hash(&wire);
        assert(deliver_slice(cli, id, &wire, &hash, 0, wire.size) == CLIENT_PARSE_DONE);
        free(wire.b);
        assert(!host.callbacks && destination.pages == original);

        if (failure == 3) {
            assert(client_cancel_request(cli, id) == CLIENT_OK); // Cancel between responses.
        } else if (failure == 5) {
            // An extra old response cannot advance a range while its next GET is still queued.
            assert(test_parse_response(cli, id, hash.b, HASH_SIZE) == CLIENT_ERR);
        } else {
            return_pending(cli);
            host.expected_page = 3;
            client_poll(cli);
            if (failure == 0) {
                uint8_t missing[BLOB_GET_RESPONSE_SIZE];
                marshal_blob_get_response(missing, BLOB_GET_NOT_FOUND);
                assert(test_parse_response(cli, id, missing, sizeof(missing)) == CLIENT_NOT_FOUND);
            } else {
                wire = range_page(cli, failure == 1 ? 4 : 3);
                if (failure == 2) {
                    wire.b[wire.size - 1] ^= 1;
                }
                hash = ciphertext_hash(&wire);
                if (failure == 4) {
                    assert(deliver_slice(cli, id, &wire, &hash, 0, 1) == CLIENT_OK);
                    assert(client_cancel_request(cli, id) == CLIENT_OK);
                    assert(cli->blob_store.table.size == 1); // Only the verified first page remains.
                } else {
                    assert(deliver_slice(cli, id, &wire, &hash, 0, wire.size) == CLIENT_ERR);
                }
                free(wire.b);
            }
        }
        assert(host.callbacks == 1);
        assert(host.completion == (failure == 0 ? CLIENT_NOT_FOUND : CLIENT_ERR));
        assert(destination.pages == original && destination.size == 1);
        assert(destination.pages[0].page_number == 99);
        finish_request(cli, id);
        recipient_list_destroy(&destination);
        destroy_client(cli);
    }
}

static int reply_to_range(struct Client* cli, ContextID id) {
    Buffer wire = range_page(cli, host.expected_page);
    HashT hash = ciphertext_hash(&wire);
    int result = deliver_slice(cli, id, &wire, &hash, 0, wire.size);
    free(wire.b);
    host.expected_page++;
    return result;
}

static void range_boundaries(void) {
    for (int scenario = 0; scenario < 4; scenario++) {
        struct Client* cli = setup();
        RecipientList destination = {0};
        FeedDirectoryEntry metadata = {.id = feed_id};
        if (scenario == 1) {
            metadata.current_recipient_page = 1;
        } else if (scenario == 2) {
            metadata.first_recipient_page = metadata.current_recipient_page = UINT64_MAX;
        }
        ContextID id;
        assert(recipient_list_get(cli, &metadata, &destination, list_ready, &host, &id) == CLIENT_OK);
        host.expected_page = metadata.first_recipient_page;
        client_poll(cli);
        if (scenario != 2) {
            uint8_t missing[BLOB_GET_RESPONSE_SIZE];
            marshal_blob_get_response(
                missing, scenario == 3 ? BLOB_GET_PENDING : BLOB_GET_NOT_FOUND
            );
            assert(test_parse_response(cli, id, missing, sizeof(missing)) ==
                   (scenario == 0 ? CLIENT_PARSE_DONE :
                    scenario == 3 ? CLIENT_PENDING : CLIENT_NOT_FOUND));
            assert(!destination.pages && !destination.size);
        } else {
            Buffer wire = range_page(cli, UINT64_MAX);
            HashT hash = ciphertext_hash(&wire);
            assert(deliver_slice(cli, id, &wire, &hash, 0, wire.size) == CLIENT_PARSE_DONE);
            assert(destination.size == 1 && destination.pages[0].page_number == UINT64_MAX);
            free(wire.b);
        }
        assert(host.callbacks == 1);
        int expected = scenario == 1 ? CLIENT_NOT_FOUND :
                       scenario == 3 ? CLIENT_PENDING : CLIENT_PARSE_DONE;
        assert(host.completion == expected);
        finish_request(cli, id);
        recipient_list_destroy(&destination);
        destroy_client(cli);
    }

    struct Client* cli = setup();
    RecipientList destination = {0};
    FeedDirectoryEntry metadata = {.id = feed_id, .first_recipient_page = 1};
    ContextID id;
    assert(recipient_list_get(cli, &metadata, &destination, list_ready, &host, &id) == CLIENT_ERR);
    metadata.first_recipient_page = 0;
    metadata.current_recipient_page = UINT64_MAX;
    assert(recipient_list_get(cli, &metadata, &destination, list_ready, &host, &id) == CLIENT_ERR);
    assert(!host.requests && !host.callbacks && !destination.pages);

    metadata.first_recipient_page = 2;
    metadata.current_recipient_page = 4;
    host.expected_page = 2;
    host.return_immediately = true;
    host.reply = reply_to_range;
    assert(recipient_list_get(cli, &metadata, &destination, list_ready, &host, &id) == CLIENT_OK);
    for (size_t step = 0; step < 10 && !host.callbacks; step++) {
        size_t requests = host.requests;
        client_poll(cli);
        assert(host.requests == requests + 1); // Synchronous responses cannot recurse into another GET.
    }
    assert(host.callbacks == 1 && host.completion == CLIENT_PARSE_DONE && host.requests == 3);
    assert(destination.size == 3);
    finish_request(cli, id);
    recipient_list_destroy(&destination);
    destroy_client(cli);
}

int main(void) {
    upload_and_load(0, 1, 0);
    upload_and_load(1, 1, 0);
    upload_and_load(300, 997, 0); // Multi-chunk page uses heap fallback beyond the pool's largest buffer.
    for (int failure = 1; failure <= 3; failure++) {
        upload_and_load(1, 1, failure);
    }
    failed_loads();
    range_load();
    failed_range_loads();
    range_boundaries();
    return 0;
}

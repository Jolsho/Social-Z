/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "response_test.h"
#include "client.h"
#include "contacts/contact_remove.h"
#include "contacts/contact_page_codec.h"
#include "contacts/contact_page_requests.h"
#include "feed/recipient_page_requests.h"
#include "permissions/permission.h"
#include "networking/context.h"
#include "crypto/encrypted_blob_reader.h"
#include "sz_common/crypto.h"
#include "sz_common/hash.h"
#include <stdlib.h>
#include <sodium.h>

static KeyPair bob, carol, dave;
static struct {
    HashT label, hash;
    Buffer bytes;
    size_t puts;
} pages[8];
static size_t page_count, callbacks, revoked, revoke_requests, get_requests, skip_failures;
static int completion, failure_mode;
static bool failed, root_revoked, inline_replies;
static ContactRemovePhase failure_phase;
static ContactRemoval* active;
static struct {
    Request request;
    HashT* hashes;
    Buffer bytes;
    Buffer* pending;
    bool ended, replied;
} requests[MAX_CONNS];

static void reply(struct Client* cli, ContextID id, bool reject);

static size_t find_page(const HashT* label) {
    for (size_t i = 0; i < page_count; i++) {
        if (hash_is_equal(label, &pages[i].label)) {
            return i;
        }
    }
    return SIZE_MAX;
}

int request_begin(struct Client* cli, ContextID id) {
    (void)cli;
    assert(!requests[id].pending);
    free(requests[id].bytes.b);
    free(requests[id].hashes);
    memset(&requests[id], 0, sizeof(requests[id]));
    return CLIENT_OK;
}

int request_write(struct Client* cli, ContextID id, Buffer* buffer) {
    assert(!requests[id].pending && buffer == &cli->net.send_buffers[id]);
    Request* request = &requests[id].request;
    if (!request->kind) {
        if (buffer->b[3] == REQUEST_REVOKE_PERMISSIONS) {
            size_t count = (buffer->size - HASH_BATCH_REQUEST_BASE_SIZE) / HASH_SIZE;
            requests[id].hashes = malloc(count * sizeof(HashT));
            assert(requests[id].hashes);
            request->data.hash_batch = (HashBatch){.hashes = requests[id].hashes, .capacity = count};
        }
        assert(parse_request(request, buffer->b, buffer->size) == 0);
        if (request->kind == REQUEST_REVOKE_PERMISSIONS) {
            Contact* contact = contact_list_find_by_key(&cli->contacts, &bob.pub);
            HashBatch* batch = &request->data.hash_batch;
            assert(contact && valid_hash_batch_request(request));
            assert(memcmp(batch->owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
            if (hash_is_equal(&batch->hashes[0], &contact->issued_contact_permission_hash)) {
                assert(batch->count == 1 && active->phase == CONTACT_REMOVE_ROOT);
                revoked = 0;
            } else {
                assert(root_revoked && active->phase == CONTACT_REMOVE_PERMISSIONS);
                assert(batch->count <= contact->issued_feed_permission_count - revoked);
                assert(memcmp(batch->hashes, contact->issued_feed_permission_hashes + revoked,
                    batch->count * sizeof(HashT)) == 0);
                revoked += batch->count;
            }
            revoke_requests++;
        } else {
            assert(root_revoked);
            assert(memcmp(request->data.blob.owner.b, cli->keys.pub.b, KEY_SIZE) == 0);
            if (request->kind == REQUEST_BLOB_PUT) {
                assert(verify_blob_request_signature(request));
                requests[id].bytes.cap = (uint32_t)request->data.blob.ciphertext_size;
                requests[id].bytes.b = malloc(requests[id].bytes.cap);
                assert(requests[id].bytes.b);
            } else {
                assert(request->kind == REQUEST_BLOB_GET);
                get_requests++;
            }
        }
    } else {
        Buffer* bytes = &requests[id].bytes;
        assert(request->kind == REQUEST_BLOB_PUT && buffer->size <= bytes->cap - bytes->size);
        memcpy(bytes->b + bytes->size, buffer->b, buffer->size);
        bytes->size += buffer->size;
    }
    requests[id].pending = buffer;
    return CLIENT_OK;
}

int request_end(struct Client* cli, ContextID id) {
    (void)cli;
    if (requests[id].request.kind == REQUEST_BLOB_PUT) {
        Buffer* bytes = &requests[id].bytes;
        assert(bytes->size == bytes->cap);
        Hasher hasher = new_hasher();
        hash_update(&hasher, bytes->b, bytes->size);
        HashT hash = hash_finalize(&hasher);
        assert(hash_is_equal(&hash, &requests[id].request.data.blob.ciphertext_hash));
    }
    requests[id].ended = true;
    if (inline_replies) {
        requests[id].replied = true;
        reply(cli, id, false);
    }
    return CLIENT_OK;
}

void request_abort(struct Client* cli, ContextID id) {
    (void)cli;
    (void)id;
}

static void reply(struct Client* cli, ContextID id, bool reject) {
    Request* request = &requests[id].request;
    if (request->kind == REQUEST_REVOKE_PERMISSIONS) {
        uint8_t bytes[HASH_BATCH_RESPONSE_SIZE];
        marshal_hash_batch_response(bytes, request->kind,
            reject ? HASH_BATCH_REJECTED : HASH_BATCH_APPLIED);
        if (!reject && active->phase == CONTACT_REMOVE_ROOT) {
            root_revoked = true;
        }
        test_parse_response(cli, id, bytes, sizeof(bytes));
        return;
    }

    size_t page = find_page(&request->data.blob.label);
    if (request->kind == REQUEST_BLOB_PUT) {
        assert(page != SIZE_MAX);
        if (!reject) {
            free(pages[page].bytes.b);
            pages[page].bytes = requests[id].bytes;
            requests[id].bytes = (Buffer){0};
            pages[page].hash = request->data.blob.ciphertext_hash;
            pages[page].puts++;
        }
        uint8_t bytes[BLOB_PUT_RESPONSE_SIZE];
        marshal_blob_put_response(bytes, reject ? BLOB_PUT_REJECTED : BLOB_PUT_STORED);
        test_parse_response(cli, id, bytes, sizeof(bytes));
        return;
    }

    if (reject || page == SIZE_MAX) {
        uint8_t bytes[BLOB_GET_RESPONSE_SIZE];
        marshal_blob_get_response(bytes, BLOB_GET_NOT_FOUND);
        test_parse_response(cli, id, bytes, sizeof(bytes));
        return;
    }
    Buffer* ciphertext = &pages[page].bytes;
    for (size_t offset = 0; offset < ciphertext->size;) {
        size_t count = ciphertext->size - offset;
        if (count > 4096) {
            count = 4096;
        }
        uint8_t bytes[HASH_SIZE + 8 + 4096];
        memcpy(bytes, pages[page].hash.b, HASH_SIZE);
        size_t prefix = HASH_SIZE;
        if (!offset) {
            uint64_t total = ciphertext->size;
            memcpy(bytes + prefix, &total, sizeof(total));
            prefix += sizeof(total);
        }
        memcpy(bytes + prefix, ciphertext->b + offset, count);
        int result = test_parse_response(cli, id, bytes, prefix + count);
        memset(bytes, 0xa5, sizeof(bytes)); // The host does not retain response input for the parser.
        offset += count;
        if (result != CLIENT_OK) {
            assert(result == CLIENT_PARSE_DONE);
            break; // A cached ciphertext can finish before every offered transport slice is needed.
        }
    }
}

static void removed(struct Client* cli, ContactRemoval* removal, int result, void* context) {
    (void)cli;
    assert(context == &callbacks && !removal->request && removal->phase == CONTACT_REMOVE_IDLE);
    assert(!removal->recipients.pages);
    callbacks++;
    completion = result;
}

static void drive_removal(struct Client* cli, ContactRemoval* removal) {
    size_t initial = callbacks;
    for (size_t step = 0; step < 1000 && callbacks == initial; step++) {
        ContextID id = removal->request;
        assert(valid_id(id));
        client_poll(cli);
        if (requests[id].ended && !requests[id].replied) {
            requests[id].replied = true;
            bool reject = !failed && failure_mode && removal->phase == failure_phase;
            if (reject && skip_failures) {
                skip_failures--;
                reject = false;
            }
            failed |= reject;
            if (reject && failure_mode == 2) {
                assert(client_cancel_request(cli, id) == CLIENT_OK);
            } else {
                reply(cli, id, reject);
            }
        }
        if (requests[id].pending) {
            Buffer* buffer = requests[id].pending;
            requests[id].pending = NULL;
            client_return_buffer(cli, buffer);
        }
    }
    assert(callbacks == initial + 1);
}

static int compare_contacts(const void* left, const void* right) {
    return memcmp(((const Contact*)left)->public_key.b, ((const Contact*)right)->public_key.b, KEY_SIZE);
}

static void add_contact(
    struct Client* cli, size_t index, const KeyPair* peer, const char* name, uint64_t page
) {
    Contact* contact = &cli->contacts.contacts[index];
    contact->public_key = peer->pub;
    contact->page_number = page;
    contact->name_size = (uint8_t)strlen(name);
    contact->name = malloc(contact->name_size + 1);
    assert(contact->name);
    memcpy(contact->name, name, contact->name_size + 1);
    assert(create_contact_permission(&contact->received_permission, peer, &cli->keys.pub) == 0);
    Perm issued;
    assert(create_contact_permission(&issued, &cli->keys, &peer->pub) == 0);
    contact->issued_contact_permission_hash = hash_perm(&issued);
}

static void add_recipient_page(
    struct Client* cli, uint8_t feed, uint64_t number, FeedRecipient* recipients, size_t count
) {
    size_t index = page_count++;
    RecipientPage page = {
        .feed_id = {{feed}}, .page_number = number, .recipients = recipients, .size = count,
    };
    recipient_page_label(&pages[index].label, &page.feed_id, number);
    Buffer* bytes = &pages[index].bytes;
    bytes->cap = (uint32_t)encrypted_blob_size(recipient_page_size(&page));
    bytes->b = malloc(bytes->cap);
    assert(bytes->b);
    size_t size;
    assert(marshal_recipient_page(bytes->b, bytes->cap, &size, &page) == 0);
    bytes->size = (uint32_t)size;
    assert(blob_encrypt_in_place(bytes, &cli->account.data_key, &pages[index].hash) == CLIENT_OK);
}

static struct Client* setup(uint32_t issued_count, bool large_page, bool only_contact) {
    memset(pages, 0, sizeof(pages));
    memset(requests, 0, sizeof(requests));
    page_count = callbacks = revoked = revoke_requests = get_requests = skip_failures = 0;
    completion = failure_mode = 0;
    failed = root_revoked = inline_replies = false;
    struct Client* cli = init_client(0);
    assert(cli && new_keypair(&cli->keys) == 0);
    cli->logged_in = true;
    cli->account.data_key = (Key){{9}};
    cli->account.first_contact_page = 4;
    cli->account.current_contact_page = only_contact ? 4 : 5;
    cli->contacts.size = only_contact ? 1 : 3;
    cli->contacts.contacts = calloc(cli->contacts.size, sizeof(Contact));
    assert(cli->contacts.contacts);
    add_contact(cli, 0, &bob, "Bob", 4);
    if (!only_contact) {
        add_contact(cli, 1, &carol, "Carol", 4);
        add_contact(cli, 2, &dave, "Dave", 5);
    }
    qsort(cli->contacts.contacts, cli->contacts.size, sizeof(Contact), compare_contacts);
    Contact* contact = contact_list_find_by_key(&cli->contacts, &bob.pub);
    contact->issued_feed_permission_count = issued_count;
    contact->issued_feed_permission_hashes = issued_count ? calloc(issued_count, sizeof(HashT)) : NULL;
    assert(!issued_count || contact->issued_feed_permission_hashes);
    for (uint32_t i = 0; i < issued_count; i++) {
        contact->issued_feed_permission_hashes[i] = (HashT){{(uint8_t)i, (uint8_t)(i >> 8), 44}};
    }

    FeedDirectory directory = {.entries = calloc(4, sizeof(FeedDirectoryEntry)), .size = 4};
    assert(directory.entries);
    for (size_t i = 0; i < 4; i++) {
        directory.entries[i].id.b[0] = (uint8_t)(i + 1);
    }
    directory.entries[0].current_recipient_page = 1;
    directory.entries[1].first_recipient_page = directory.entries[1].current_recipient_page = 3;
    assert(feed_collection_load(&cli->feeds, &directory) == 0);

    Perm removed_permission = {.giver = bob.pub, .recipient = cli->keys.pub, .kind = PERMISSION_FEED};
    size_t kept_count = large_page ? 300 : 1;
    Perm* kept_permissions = calloc(kept_count, sizeof(Perm));
    assert(kept_permissions);
    for (size_t i = 0; i < kept_count; i++) {
        kept_permissions[i] = (Perm){.giver = carol.pub, .recipient = cli->keys.pub, .kind = PERMISSION_FEED};
    }
    FeedRecipient recipients[] = {
        {.public_key = bob.pub, .permissions = &removed_permission, .permission_count = 1},
        {.public_key = carol.pub, .permissions = kept_permissions, .permission_count = (uint32_t)kept_count},
    };
    add_recipient_page(cli, 1, 0, recipients, only_contact ? 1 : 2);
    add_recipient_page(cli, 1, 1, recipients, 1);
    add_recipient_page(cli, 2, 3, only_contact ? NULL : recipients + 1, only_contact ? 0 : 1);
    add_recipient_page(cli, 4, 0, NULL, 0); // Feed 3 intentionally has no saved recipient page 0.
    free(kept_permissions);

    for (uint64_t number = 4; number <= cli->account.current_contact_page; number++) {
        size_t index = page_count++;
        contact_page_label(&pages[index].label, number);
        Buffer* bytes = &pages[index].bytes;
        bytes->cap = (uint32_t)encrypted_blob_size(contact_page_size(&cli->contacts, number, NULL));
        bytes->b = malloc(bytes->cap);
        assert(bytes->b);
        size_t size;
        assert(marshal_contact_page(bytes->b, bytes->cap, &size, &cli->contacts, number, NULL) == 0);
        bytes->size = (uint32_t)size;
        assert(blob_encrypt_in_place(bytes, &cli->account.data_key, &pages[index].hash) == CLIENT_OK);
    }
    return cli;
}

static Buffer decrypt_page(struct Client* cli, size_t index) {
    Buffer* ciphertext = &pages[index].bytes;
    Buffer plaintext = {.b = malloc(ciphertext->size), .cap = ciphertext->size};
    assert(plaintext.b);
    uint8_t scratch_bytes[CRYPT_RECORD_MAX + ENCRYPTED_CHUNK_OVERHEAD];
    Buffer scratch = {scratch_bytes, sizeof(scratch_bytes), 0};
    EncryptedBlobReader reader = {.remaining = ciphertext->size};
    for (size_t offset = 0; offset < ciphertext->size;) {
        size_t consumed;
        int result = parse_encrypted_blob(&reader, &cli->account.data_key, &scratch,
            ciphertext->b + offset, ciphertext->size - offset, &consumed);
        assert(result == ENCRYPTED_BLOB_CHUNK || result == ENCRYPTED_BLOB_DONE);
        memcpy(plaintext.b + plaintext.size, scratch.b, scratch.size);
        plaintext.size += scratch.size;
        offset += consumed;
    }
    assert(finish_encrypted_blob(&reader) == ENCRYPTED_BLOB_DONE);
    return plaintext;
}

static void check_removed(struct Client* cli, bool large_page, bool only_contact) {
    assert(!contact_list_find_by_key(&cli->contacts, &bob.pub));
    assert(cli->contacts.size == (only_contact ? 0 : 2));
    assert(cli->account.first_contact_page == 4);
    assert(cli->account.current_contact_page == (only_contact ? 4 : 5));
    for (size_t i = 0; i < 4; i++) {
        RecipientList* list = &cli->feeds.items[i].recipients;
        for (size_t j = 0; j < list->size; j++) {
            RecipientPage* page = &list->pages[j];
            for (size_t k = 0; k < page->size; k++) {
                assert(memcmp(page->recipients[k].public_key.b, bob.pub.b, KEY_SIZE) != 0);
            }
        }
    }
    if (!only_contact) {
        assert(cli->feeds.items[0].recipients.pages[0].recipients[0].permission_count ==
            (large_page ? 300 : 1));
    }
    assert(cli->feeds.items[0].recipients.pages[1].size == 0);
    assert(cli->feeds.directory.entries[0].current_recipient_page == 1);
    assert(pages[0].puts == 1 && pages[1].puts == 1 && !pages[2].puts && !pages[3].puts);

    // Verify the durable page snapshots, not just the new live lists.
    for (size_t i = 0; i < 2; i++) {
        Buffer plaintext = decrypt_page(cli, i);
        RecipientPage page = {0};
        HashT feed = {{1}};
        assert(parse_recipient_page(&page, plaintext.b, plaintext.size, &feed, &cli->keys.pub) == 0);
        assert(page.size == (i || only_contact ? 0 : 1));
        if (page.size) {
            assert(memcmp(page.recipients[0].public_key.b, carol.pub.b, KEY_SIZE) == 0);
        }
        recipient_page_destroy(&page);
        free(plaintext.b);
    }
    Buffer plaintext = decrypt_page(cli, 4);
    ContactList contacts = {0};
    uint64_t number;
    assert(parse_contact_page(&contacts, &number, plaintext.b, plaintext.size, &cli->keys.pub) == 0);
    assert(number == 4 && contacts.size == (only_contact ? 0 : 1));
    assert(!contact_list_find_by_key(&contacts, &bob.pub));
    contact_list_destroy(&contacts);
    free(plaintext.b);
}

static void destroy(struct Client* cli) {
    for (ContextID id = 1; id < MAX_CONNS; id++) {
        assert(!requests[id].pending);
        free(requests[id].hashes);
        free(requests[id].bytes.b);
    }
    for (size_t i = 0; i < page_count; i++) {
        free(pages[i].bytes.b);
    }
    // Completed GETs legitimately cache pooled ciphertext until the store releases it.
    store_destroy(&cli->blob_store);
    for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
        assert(cli->pool.buckets[i].available == cli->pool.buckets[i].capacity);
    }
    destroy_client(cli);
}

static void successful_removal(
    uint32_t issued_count, bool large_page, bool only_contact, bool inline_reply
) {
    struct Client* cli = setup(issued_count, large_page, only_contact);
    inline_replies = inline_reply;
    ContactRemoval removal = {0};
    active = &removal;
    assert(contact_remove(cli, &removal, &bob.pub, removed, &callbacks) == CLIENT_OK);
    assert(contact_remove(cli, &removal, &bob.pub, removed, &callbacks) == CLIENT_CONN_BUSY);
    assert(!callbacks && contact_list_find_by_key(&cli->contacts, &bob.pub));
    drive_removal(cli, &removal);
    assert(completion == CLIENT_PARSE_DONE && revoked == issued_count && get_requests == 5);
    size_t capacity = (cli->pool.buckets[BUFFER_BUCKETS - 1].buffer_size -
        HASH_BATCH_REQUEST_BASE_SIZE) / HASH_SIZE;
    assert(revoke_requests == 1 + (issued_count + capacity - 1) / capacity);
    check_removed(cli, large_page, only_contact);
    assert(contact_remove(cli, &removal, &bob.pub, removed, &callbacks) == CLIENT_NOT_FOUND);
    assert(callbacks == 1);
    destroy(cli);
}

static void failed_attempts(bool after_partial_save) {
    const ContactRemovePhase phases[] = {
        CONTACT_REMOVE_ROOT, CONTACT_REMOVE_PERMISSIONS, CONTACT_REMOVE_LOAD,
        CONTACT_REMOVE_SAVE_RECIPIENT, CONTACT_REMOVE_SAVE_CONTACT,
    };
    for (size_t stage = 0; stage < sizeof(phases) / sizeof(phases[0]); stage++) {
        if (after_partial_save && phases[stage] != CONTACT_REMOVE_SAVE_RECIPIENT) {
            continue;
        }
        for (int mode = 1; mode <= 2; mode++) {
            struct Client* cli = setup(3, false, false);
            failure_phase = phases[stage];
            failure_mode = mode;
            skip_failures = after_partial_save ? 1 : 0;
            ContactRemoval removal = {0};
            active = &removal;
            assert(contact_remove(cli, &removal, &bob.pub, removed, &callbacks) == CLIENT_OK);
            drive_removal(cli, &removal);
            assert(failed && completion < 0 && contact_list_find_by_key(&cli->contacts, &bob.pub));
            assert(!pages[4].puts && !removal.recipients.pages);
            failure_mode = 0;
            assert(contact_remove(cli, &removal, &bob.pub, removed, &callbacks) == CLIENT_OK);
            drive_removal(cli, &removal);
            assert(completion == CLIENT_PARSE_DONE && callbacks == 2);
            check_removed(cli, false, false);
            destroy(cli);
        }
    }
}

static void no_next_context(void) {
    struct Client* cli = setup(3, false, false);
    ContactRemoval removal = {0};
    active = &removal;
    assert(contact_remove(cli, &removal, &bob.pub, removed, &callbacks) == CLIENT_OK);
    ContextID held[MAX_CONNS];
    size_t count = 0;
    for (ContextID id; valid_id(id = networker_new_context(&cli->net));) {
        held[count++] = id;
    }
    drive_removal(cli, &removal);
    assert(completion == CLIENT_CONN_BUSY && root_revoked && callbacks == 1);
    assert(contact_list_find_by_key(&cli->contacts, &bob.pub) && !get_requests && !pages[4].puts);
    for (size_t i = 0; i < count; i++) {
        networker_close_context(&cli->net, held[i]);
    }
    assert(contact_remove(cli, &removal, &bob.pub, removed, &callbacks) == CLIENT_OK);
    drive_removal(cli, &removal);
    assert(completion == CLIENT_PARSE_DONE && callbacks == 2);
    check_removed(cli, false, false);
    destroy(cli);
}

static void no_feeds(void) {
    struct Client* cli = setup(0, false, false);
    feed_collection_destroy(&cli->feeds);
    ContactRemoval removal = {0};
    active = &removal;
    assert(contact_remove(cli, &removal, &bob.pub, removed, &callbacks) == CLIENT_OK);
    drive_removal(cli, &removal);
    assert(completion == CLIENT_PARSE_DONE && !get_requests && revoke_requests == 1);
    assert(!contact_list_find_by_key(&cli->contacts, &bob.pub) && pages[4].puts == 1);
    destroy(cli);
}

int main(void) {
    assert(new_keypair(&bob) == 0 && new_keypair(&carol) == 0 && new_keypair(&dave) == 0);
    successful_removal(3, false, false, false);
    successful_removal(2200, true, false, false);
    successful_removal(0, false, true, false);
    successful_removal(0, false, false, true);
    failed_attempts(false);
    failed_attempts(true);
    no_next_context();
    no_feeds();
    sodium_memzero(&bob, sizeof(bob));
    sodium_memzero(&carol, sizeof(carol));
    sodium_memzero(&dave, sizeof(dave));
    return 0;
}

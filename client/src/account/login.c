/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "client.h"
#include "networking/context.h"
#include "account/login.h"
#include "networking/dispatch.h"
#include "blob/blob_transfer.h"
#include "blob/blob_get.h"
#include "feed/feed_directory_requests.h"
#include "contacts/contact_page_requests.h"
#include "contacts/contact_page_codec.h"
#include <sodium.h>
#include <stdlib.h>

CleanupResult login_cleanup(struct Client* cli, ContextID id) {
    if (cli->login_id == id) {
        LoginOperation* login = cli->net.states[id].context;
        blob_discard_partial(cli, id, &login->blob);
        encrypted_blob_clear(cli, id, &login->page_blob);

        Buffer* password = &login->password;
        if (password->b) {
            sodium_memzero(password->b, password->cap);
            buffer_pool_push(&cli->pool, password->b, password->cap);
        }
        if (login->plaintext.b) {
            sodium_memzero(login->plaintext.b, login->plaintext.cap);
            if (login->plaintext_pooled) {
                buffer_pool_push(&cli->pool, login->plaintext.b, login->plaintext.cap);
            } else {
                free(login->plaintext.b);
            }
        }
        feed_directory_destroy(&login->directory);
        contact_list_destroy(&login->contacts);
        free(login->pending_contacts.permissions);
        sodium_memzero(login, sizeof(*login));
        free(login);
        cli->login_id = 0;
    }

    return CLEANUP_DONE;
}

int login_send_next_page(struct Client* cli, ContextID id) {
    LoginOperation* login = cli->net.states[id].context;
    networker_stop_sending(&cli->net, id);

    HashT label;
    if (login->phase == LOGIN_DIRECTORY) {
        feed_directory_label(&label);
    } else if (login->phase == LOGIN_PENDING_CONTACTS) {
        pending_contacts_label(&label);
    } else {
        contact_page_label(&label, login->contact_page);
    }
    return blob_send_get(cli, id, &login->keys.pub, &label);
}

static int login_page_plaintext(
    struct Client* cli, ContextID id, const uint8_t* bytes, size_t size
) {
    LoginOperation* login = cli->net.states[id].context;
    Buffer* plaintext = &login->plaintext;
    if (!size) {
        return CLIENT_OK;
    }
    uint64_t maximum = login->page_blob.total_size -
        ENCRYPTED_BLOB_HEADER_SIZE - ENCRYPTED_CHUNK_OVERHEAD;
    if (maximum > UINT32_MAX) {
        return CLIENT_ERR;
    }
    if (maximum > plaintext->cap) {
        // Reuse the previous page's allocation when it fits; otherwise return it before acquiring.
        if (plaintext->b) {
            sodium_memzero(plaintext->b, plaintext->cap);
            if (login->plaintext_pooled) {
                buffer_pool_push(&cli->pool, plaintext->b, plaintext->cap);
            } else {
                free(plaintext->b);
            }
        }
        *plaintext = (Buffer){0};
        size_t capacity = (size_t)maximum;
        plaintext->b = buffer_pool_pop(&cli->pool, &capacity);
        login->plaintext_pooled = plaintext->b != NULL;
        if (!plaintext->b) {
            capacity = (size_t)maximum;
            plaintext->b = malloc(capacity);
        }
        if (!plaintext->b) {
            return CLIENT_ERR;
        }
        plaintext->cap = (uint32_t)capacity;
    }
    if (size > plaintext->cap - plaintext->size) {
        return CLIENT_ERR;
    }
    memcpy(plaintext->b + plaintext->size, bytes, size);
    plaintext->size += size;
    return CLIENT_OK;
}

static int login_send_request(struct Client* cli, ContextID id) {
    RequestContext* state = &cli->net.states[id];
    LoginOperation* login = state->context;
    if (state->state != CON_IDLE || state->send_owner != BUFFER_CLIENT) {
        return CLIENT_CONN_BUSY;
    }

    Buffer* request = &cli->net.send_buffers[id];
    uint32_t size = 6 + account_username_size(login->username);

    if (buffer_ensure_min_cap(&cli->pool, request, size) != CLIENT_OK) {
        networker_close_context(&cli->net, id);
        return CLIENT_ERR;
    }

    marshal_account_request(request->b, login->username);
    request->size = size;
    if (context_send_request(&cli->net, id) != CLIENT_OK) {
        return CLIENT_ERR;
    }

    if (cli->logged_in) {
        return CLIENT_PARSE_DONE;
    }

    return cli->login_id == id ? CLIENT_OK : CLIENT_ERR;
}

int client_login(
    struct Client* cli,
    const char* username,
    const uint8_t* password,
    size_t password_size,
    ContextID* id
) {
    if (!cli || !id || !password || !password_size ||
        password_size > LOGIN_PASSWORD_MAX || !account_username_size(username)) {
        return CLIENT_ERR;
    }
    if (cli->logged_in || cli->login_id) {
        return CLIENT_CONN_BUSY;
    }

    ContextID context = networker_new_context(&cli->net);
    if (!valid_id(context)) {
        return CLIENT_CONN_BUSY;
    }

    LoginOperation* login = calloc(1, sizeof(*login));
    if (!login) {
        networker_close_context(&cli->net, context);
        return CLIENT_ERR;
    }
    cli->net.states[context].handler_id = HANDLER_ID_USER_DATA;
    cli->net.states[context].context = login;
    cli->login_id = context;

    size_t capacity = password_size;
    uint8_t* secret = buffer_pool_pop(&cli->pool, &capacity);
    if (!secret) {
        networker_close_context(&cli->net, context);
        return CLIENT_ERR;
    }

    login->password = (Buffer){secret, capacity, password_size};
    memcpy(secret, password, password_size);
    memcpy(login->username, username, account_username_size(username) + 1);

    *id = context;

    return login_send_request(cli, context);
}

int client_cancel_login(struct Client* cli) {
    if (!cli) {
        return CLIENT_ERR;
    }
    if (cli->login_id) {
        return networker_cancel_request(&cli->net, cli->login_id);
    }

    return CLIENT_OK;
}

bool client_is_logged_in(const struct Client* cli) {
    return cli && cli->logged_in;
}

int client_get_public_key(const struct Client* cli, uint8_t public_key[32]) {
    if (!cli || !public_key || !cli->logged_in) {
        return CLIENT_ERR;
    }

    memcpy(public_key, cli->keys.pub.b, KEY_SIZE);

    return CLIENT_OK;
}

int login_handle_response(
    struct Client* cli,
    ContextID id,
    uint8_t* b,
    uint64_t len,
    uint64_t* consumed
) {
    *consumed = len;

    if (!valid_id(id)) {
        return CLIENT_INVALID_ID;
    }
    if (!cli || cli->login_id != id) {
        return CLIENT_ERR;
    }

    LoginOperation* login = cli->net.states[id].context;
    int r = CLIENT_ERR;

    if (login->phase != LOGIN_ACCOUNT) {
        if (cli->net.states[id].state != CON_RECEIVING) {
            goto done;
        }
        r = encrypted_blob_read(cli, id, &login->page_blob, b, len, login_page_plaintext);
        if (r == CLIENT_OK) {
            return r;
        }

        bool missing = r == CLIENT_NOT_FOUND;
        bool empty_contacts = login->phase == LOGIN_CONTACTS &&
            login->account.first_contact_page == 0 && login->account.current_contact_page == 0;
        if (missing && (login->phase == LOGIN_DIRECTORY ||
            login->phase == LOGIN_PENDING_CONTACTS || empty_contacts)) {
            r = CLIENT_PARSE_DONE;
        }
        if (r != CLIENT_PARSE_DONE) {
            goto done;
        }

        Buffer* plaintext = &login->plaintext;
        if (login->phase == LOGIN_DIRECTORY) {
            if (!missing && parse_feed_directory(
                    &login->directory, plaintext->b, plaintext->size
                ) != FEED_DIRECTORY_OK) {
                r = CLIENT_ERR;
                goto done;
            }
            login->phase = LOGIN_CONTACTS;
            login->contact_page = login->account.first_contact_page;
        } else if (login->phase == LOGIN_CONTACTS) {
            // Reject a valid but differently numbered page before appending its contacts.
            uint64_t number = 0;
            if (plaintext->size >= CONTACT_PAGE_HEADER_SIZE) {
                for (size_t i = 4; i < 12; i++) {
                    number = (number << 8) | plaintext->b[i];
                }
            }
            if (!missing && (plaintext->size < CONTACT_PAGE_HEADER_SIZE ||
                number != login->contact_page || parse_contact_page(
                    &login->contacts, &number, plaintext->b, plaintext->size, &login->keys.pub
                ) != 0)) {
                r = CLIENT_ERR;
                goto done;
            }
            if (login->contact_page == login->account.current_contact_page) {
                login->phase = LOGIN_PENDING_CONTACTS;
            } else {
                login->contact_page++; // Compare before incrementing so UINT64_MAX never wraps.
            }
        } else {
            if (!missing && parse_pending_contacts(
                    &login->pending_contacts, plaintext->b, plaintext->size, &login->keys.pub
                ) != CLIENT_OK) {
                r = CLIENT_ERR;
                goto done;
            }
            pending_contacts_prune(&login->pending_contacts, &login->contacts);

            // Every referenced page is verified. Install all state after the last fallible step.
            if (feed_collection_load(&cli->feeds, &login->directory) != FEED_DIRECTORY_OK) {
                r = CLIENT_ERR;
                goto done;
            }

            contact_list_destroy(&cli->contacts);
            cli->contacts = login->contacts;
            login->contacts = (ContactList){0};

            free(cli->pending_contacts.permissions);
            cli->pending_contacts = login->pending_contacts;
            login->pending_contacts = (PendingContacts){0};

            cli->account = login->account;
            cli->keys = login->keys;
            memcpy(cli->account_key_envelope, login->key_envelope, ACCOUNT_KEY_ENVELOPE_SIZE);
            memcpy(cli->username, login->username, sizeof(cli->username));
            cli->logged_in = true;
            goto done;
        }

        // Reuse the reader and staging buffer for the next sequential GET.
        encrypted_blob_clear(cli, id, &login->page_blob);
        login->page_blob.key = login->account.data_key;
        if (plaintext->b) {
            sodium_memzero(plaintext->b, plaintext->size);
        }
        plaintext->size = 0;
        cli->net.states[id].request_started = false;
        networker_start_sending(&cli->net, id);
        return CLIENT_PARSE_DONE;
    }

    if (!b) {
        goto done;
    }

    if (!login->metadata_ready) {
        if (len != ACCOUNT_RESPONSE_METADATA_SIZE ||
            parse_account_response_metadata(&login->metadata, b, (size_t)len) != 0 ||
            login->metadata.size != ENCRYPTED_ACCOUNT_HEADER_SIZE) {
            goto done;
        }
        login->metadata_ready = true;
        // The node sends the encrypted header next; no second request is needed.
        return CLIENT_OK;
    }
    if (len < HASH_SIZE || len > HASH_SIZE + sizeof(uint64_t) + ENCRYPTED_ACCOUNT_HEADER_SIZE ||
        memcmp(b, login->metadata.hash.b, HASH_SIZE) != 0) {
        goto done;
    }
    if (!login->blob.active) {
        uint64_t size;
        if (len < HASH_SIZE + sizeof(size)) {
            goto done;
        }
        memcpy(&size, b + HASH_SIZE, sizeof(size));
        if (size != login->metadata.size) {
            goto done;
        }
    }

    r = parse_blob(cli, id, &login->blob, b, len, NULL);
    if (r == CLIENT_OK) {
        return r;
    }
    if (r != CLIENT_PARSE_DONE) {
        goto done;
    }

    StoreItem* item = store_get_item(&cli->blob_store, &login->metadata.hash);
    r = CLIENT_ERR;

    if (!item || item->size != ENCRYPTED_ACCOUNT_HEADER_SIZE || item->received != item->size) {
        goto done;
    }
    if (decrypt_account_header(
        &login->account, &login->keys, &login->metadata.account,
        login->username, login->password.b, login->password.size, item->b, item->size
    ) == 0) {
        memcpy(login->key_envelope, item->b, ACCOUNT_KEY_ENVELOPE_SIZE);
        sodium_memzero(login->password.b, login->password.cap);
        buffer_pool_push(&cli->pool, login->password.b, login->password.cap);
        login->password = (Buffer){0};

        login->page_blob.key = login->account.data_key;
        login->page_blob.transfer.max_size = encrypted_blob_size(CRYPT_RECORD_MAX);
        // Polling waits for the previous host-held buffer before fetching the directory.
        login->phase = LOGIN_DIRECTORY;
        cli->net.states[id].request_started = false;
        networker_start_sending(&cli->net, id);
        return CLIENT_PARSE_DONE;
    }

done:
    networker_close_context(&cli->net, id);

    return r;
}

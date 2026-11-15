/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma  once
#include "wrld/wrld.h"
#include "networking/networker.h"
#include "memory/store.h"
#include "feed/feed.h"
#include "filesystem/filesystem.h"
#include "account/account.h"
#include "contacts/contacts.h"
#include "contacts/pending_contacts.h"
#include "inbox/inbox.h"
#include "inbox/voucher_pages.h"

#ifdef NATIVE

//#include "net/networker.h"
    /*
     *  TODO
     *      Also we are going to need connection manager and shit for native.
     *          Like progress trackers and shit. (offsets in store copying).
     *  So we read in buffers from network.
     *  We then parse out crypto stuff and decrypt.
     *      (keys / ID & nonce & stuff) then decrypt chunk.
     *  We then copy then parse the decrypted body.
     *  And copy what we want into another buffer which can be stored.
    */

#endif


struct Client {
    ///////////// USER //////////////
    KeyPair         keys;
    AccountHeader   account;
    // Preserve the password-wrapped key for header updates without retaining unlock credentials.
    uint8_t         account_key_envelope[ACCOUNT_KEY_ENVELOPE_SIZE];
    char            username[ACCOUNT_USERNAME_MAX + 1];
    Key             node_peer_key;
    bool            logged_in;
    ContextID       login_id;

    ///////// DATA STORES ///////////
    FeedCollection  feeds;
    ContactList     contacts;
    PendingContacts pending_contacts;
    Inbox           inbox;
    VoucherInbox    voucher_inbox;
    struct VoucherPagePass* voucher_pass; // Borrowed while a page pass is active.
    Store           blob_store;


    /////////// BUFFERS /////////////
    BufferPool      pool;


    /////////// NETWORKING /////////////
    Networker       net;
    FileSystem      fs;


    /////////// ECS WORLD STATE /////////////
    World           wrld;
};

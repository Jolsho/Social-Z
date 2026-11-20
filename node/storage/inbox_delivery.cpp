/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "inbox.h"
#include "accounts.h"
#include "permissions.h"
#include "sz_common/crypto.h"
#include <cerrno>
#include <ctime>

static bool verify_inbox_content(const InboxRecord& record, uint64_t now) {
    const auto& contact = record.contact_permission;
    const auto& invitation = record.invitation;
    bool reply = record.kind == INBOX_FEED_REPLY;
    const Key& inviter = reply ? contact.giver : contact.recipient;
    const Key& invitee = reply ? contact.recipient : contact.giver;
    if (invitation.sender != inviter || invitation.recipient != invitee || invitation.expires_at <= now) {
        return false;
    }

    HashT invitation_hash = hash_feed_invitation(&invitation);
    if (!valid_signature(&invitation.sender, &invitation.signature, &invitation_hash)) {
        return false;
    }
    if (!reply) {
        return true;
    }

    // The recipient client checks the invitation binding inside the encrypted FEED body.
    const auto& feed = record.feed_permission;
    HashT feed_hash = hash_perm(&feed);
    return feed.giver == invitee && feed.recipient == inviter &&
        valid_signature(&feed.giver, &feed.signature, &feed_hash);
}

static InboxDeliveryStatus store_delivery(const InboxStore& inbox, const LocalAccounts& accounts,
                                          BufferStore* buffers, const InboxRecord& record) {
    time_t now = time(nullptr);
    if (now < 0) {
        return INBOX_DELIVERY_RETRY;
    }

    const auto& contact = record.contact_permission;
    HashT hash = hash_perm(&contact);
    if (!accounts.by_key.contains(contact.giver) ||
        !valid_signature(&contact.giver, &contact.signature, &hash) ||
        !verify_inbox_content(record, static_cast<uint64_t>(now))) {
        return INBOX_DELIVERY_DENIED;
    }

    MDB_txn* txn;
    if (mdb_txn_begin(inbox.db->env_, nullptr, 0, &txn) != 0) {
        return INBOX_DELIVERY_RETRY;
    }

    // Revocation and appending share the same registry transaction.
    auto key = permission_registry_key(contact.giver, hash);
    int result = exists(inbox.db, key.data(), key.size(), txn);
    if (result != 0) {
        mdb_txn_abort(txn);
        return result == MDB_NOTFOUND ? INBOX_DELIVERY_DENIED : INBOX_DELIVERY_RETRY;
    }

    result = append_inbox_record(inbox, txn, buffers, contact.giver, record, now);
    if (result != 0) {
        mdb_txn_abort(txn);
        return result == ENOSPC ? INBOX_DELIVERY_FULL : INBOX_DELIVERY_RETRY;
    }
    return mdb_txn_commit(txn) == 0 ? INBOX_DELIVERY_STORED : INBOX_DELIVERY_RETRY;
}

BlobReply admit_inbox_delivery(const InboxStore& inbox, const LocalAccounts& accounts,
                               BufferStore* buffers, const Msg& msg) {
    const Vec* input = msg.data;
    if (!input || input->len > input->cap ||
        (input->len != INBOX_INVITATION_SIZE && input->len != INBOX_REPLY_SIZE)) {
        return {FS_BLOB_FAILED};
    }

    // Reserve the acknowledgement before starting a mutation.
    Vec* reply = grab_buff(buffers, 1);
    if (!reply) {
        return {FS_BLOB_FAILED};
    }

    InboxRecord record;
    int consumed = parse_inbox_record(&record, input->b, input->len);
    uint8_t status = INBOX_DELIVERY_DENIED;
    if (consumed > 0 && static_cast<size_t>(consumed) == input->len) {
        status = store_delivery(inbox, accounts, buffers, record);
    }
    vec_write(reply, &status, sizeof(status));
    return {FS_INBOX_DELIVERY_REPLY, reply};
}

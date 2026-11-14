/*
 * Copyright (c) 2026 Jolsho
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "sz_node/msgT.h"
#include "sz_common/paths.h"
#include "sz_common/codec.h"
#include "sz_common/crypto.h"
#include "manager.h"
#include "sz_common/hash.h"
#include "sz_node/utils/error.h"


static constexpr uint8_t ACCEPTED{ 1 };

void FS::give_local(const Msg* msg, Error& e) {
    Perm p{};
    size_t permission_size = unmarshal_perm(msg->data->c, vec_remaining(msg->data), &p);
    if (!permission_size) {
        e.code = E_MALFORMED;
        e.msg = "give_local() :: malformed permission";
        return;
    }
    msg->data->c += permission_size;

    if (!locals_.by_key.contains(p.giver)) {
        e.code = E_NOTLOCAL;
        e.msg = "give_local() :: Not Local";
        e.key = p.recipient;
        return;
    }

    HashT p_hash = hash_perm(&p);
    if (!valid_signature(&p.giver, &p.signature, &p_hash)) {
        e.code = E_UNAUTHORIZED;
        e.msg = "give_local() :: Fake Signature";
        return;
    }

    new_pending_perm(p_hash);

    Msg* m = consume_msg(free_out_msgs_);
    if (!m) {
        e.code = E_INTERNAL;
        e.msg = "give_local() :: too_main_ no msgs.";
        return;
    }

    m->priority = PRIORITY_WORK;
    m->too = ACTOR_P2P;
    m->code = P2P_BROADCAST;
    m->data = grab_buff(buffers_, 
        sizeof(PktCode) + sizeof(Actors) + 
        sizeof(uint64_t) + (KEY_SIZE * 1) + 
        PERMISSION_MAX_SIZE
    );

    FS_PATH p1 = FS_GIVE;
    Actors dst = ACTOR_FS;
    uint64_t recip_count = 1;

    vec_write(m->data, &p1, sizeof(FS_PATH));
    vec_write(m->data, &dst, sizeof(Actors));
    vec_write(m->data, &recip_count, sizeof(uint64_t));
    vec_write(m->data, p.recipient.b, KEY_SIZE);
    vec_grow_by(m->data, marshal_perm(m->data->c, &p));
}

/// We receive a permission to post to a remote node.
void FS::give_remote(const Msg* msg, Error& e) {

    Perm p{};
    size_t permission_size = unmarshal_perm(msg->data->c, vec_remaining(msg->data), &p);
    if (!permission_size) {
        e.code = E_MALFORMED;
        e.msg = "give_remote() :: malformed permission";
        return;
    }
    msg->data->c += permission_size;

    if (!locals_.by_key.contains(p.recipient)) {
        e.code = E_NOTLOCAL;
        e.msg = "give_remote() :: Not Local ";
        e.key = p.recipient;
        return;
    }

    HashT p_hash = hash_perm(&p);
    if (!valid_signature(&p.giver, &p.signature, &p_hash)) {
        e.code = E_UNAUTHORIZED;
        e.msg = "give_remote() :: Fake Signature";
        return;
    }

    new_pending_perm(p_hash);

    Msg* m = consume_msg(free_out_msgs_);
    if (!m) {
        e.code = E_INTERNAL;
        e.msg = "give_remote() :: too_main_ no msgs.";
        return;
    }
    m->priority = PRIORITY_WORK;
    m->too = ACTOR_DB;
    m->data = grab_buff(buffers_, sizeof(DB_PATH) + PERMISSION_MAX_SIZE);

    DB_PATH p1 = DB_PERM_INSERT;
    vec_write(m->data, &p1, sizeof(DB_PATH));

    vec_grow_by(m->data, marshal_perm(m->data->c, &p));
};

/// Remote accepts or denies a permission we offered them.
void FS::settle_remote(const Msg* msg, Error& e) {
    Perm p{};
    size_t permission_size = unmarshal_perm(msg->data->c, vec_remaining(msg->data), &p);
    if (!permission_size ||
        vec_remaining(msg->data) < permission_size + 1 + SIGNATURE_SIZE) {
        e.code = E_MALFORMED;
        e.msg = "settle_remote() :: malformed permission";
        return;
    }
    msg->data->c += permission_size;
    
    HashT p_hash = hash_perm(&p);

    // ENSURE WE SENT AND CURRENTLY HOLD THE PERMISSION
    if (!locals_.by_key.contains(p.giver)) {
        e.code = E_NOTLOCAL;
        e.msg = "settle_remote() :: Not Local ";
        e.key = p.giver;
        return;
    }

    if (!valid_signature(&p.giver, &p.signature, &p_hash)) {
        e.code = E_UNAUTHORIZED;
        e.msg = "settle_remote() :: Fake Signature";
        return;
    }

    // Extract whether the recipient has accepted the permission
    uint8_t flags;
    vec_read(msg->data, &flags, sizeof(uint8_t));

    Hasher h = new_hasher();
    hash_update(&h, p_hash.b, HASH_SIZE);
    hash_update(&h, &flags, sizeof(uint8_t));
    HashT accept_hash = hash_finalize(&h);

    Signature sig;
    vec_read(msg->data, sig.b, SIGNATURE_SIZE);

    if (!valid_signature(&p.recipient, &sig, &accept_hash)) {
        e.code = E_UNAUTHORIZED;
        e.msg = "settle_remote() :: Fake Signature";
        return;
    }


    int mcode = NOTI_DECLINED;
    if ((flags & ACCEPTED) == ACCEPTED) {
        mcode = NOTI_ACCEPTED;

        auto txn = start_txn(db_);
        e.r = put(db_, p_hash.b, HASH_SIZE, p_hash.b, HASH_SIZE, txn);
        end_txn(db_, txn, e.r);
        if (e.r != 0) {
            e.code = E_INTERNAL;
            e.msg = "settle_remote() :: Put perm hash";
            return;
        }
    }


    Msg* m = consume_msg(free_out_msgs_);
    if (!m) {
        e.code = E_INTERNAL;
        e.msg = "settle_remote() :: too_main_ no msgs.";
        return;
    }
    m->priority = PRIORITY_WORK;
    m->too = ACTOR_SZ;
    m->code = mcode;
    m->data = grab_buff(buffers_, PERMISSION_MAX_SIZE);
    vec_grow_by(m->data, marshal_perm(m->data->c, &p));
};

void FS::ask_local(const Msg* msg, Error& e) {
    Perm p{};
    size_t permission_size = unmarshal_perm(msg->data->c, vec_remaining(msg->data), &p);
    if (!permission_size) {
        e.code = E_MALFORMED;
        e.msg = "ask_local() :: malformed permission";
        return;
    }
    msg->data->c += permission_size;
    HashT p_hash = hash_perm(&p);

    if (!locals_.by_key.contains(p.recipient)) {
        e.code = E_NOTLOCAL;
        e.msg = "ask_local() :: Not Local ";
        e.key = p.recipient;
        return;
    }

    if (!valid_signature(&p.recipient, &p.signature, &p_hash)) {
        e.code = E_UNAUTHORIZED;
        e.msg = "ask_local() :: Fake Signature";
        return;
    }

    Msg* m = consume_msg(free_out_msgs_);
    if (!m) {
        e.code = E_INTERNAL;
        e.msg = "ask_local() :: too_main_ no msgs.";
        return;
    }
    m->priority = PRIORITY_WORK;
    m->too = ACTOR_P2P;
    m->code = P2P_BROADCAST;
    m->data = grab_buff(buffers_, 
        sizeof(PktCode) + sizeof(Actors) + 
        sizeof(uint64_t) + (KEY_SIZE * 1) + 
        PERMISSION_MAX_SIZE
    );
    FS_PATH p1 = FS_ASK;
    Actors dst = ACTOR_FS;
    uint64_t recip_count = 1;

    vec_write(m->data, &p1, sizeof(FS_PATH));
    vec_write(m->data, &dst, sizeof(Actors));
    vec_write(m->data, &recip_count, sizeof(uint64_t));
    vec_write(m->data, p.recipient.b, KEY_SIZE);
    vec_grow_by(m->data, marshal_perm(m->data->c, &p));
}


/// Remote asks for a specific permission.
void FS::ask_remote(const Msg* msg, Error& e) {
    Perm p{};
    size_t permission_size = unmarshal_perm(msg->data->c, vec_remaining(msg->data), &p);
    if (!permission_size) {
        e.code = E_MALFORMED;
        e.msg = "ask_remote() :: malformed permission";
        return;
    }
    msg->data->c += permission_size;

    HashT p_hash = hash_perm(&p);

    if (!locals_.by_key.contains(p.giver)) {
        e.code = E_NOTLOCAL;
        e.msg = "ask_remote() :: Not Local ";
        e.key = p.giver;
        return;
    }

    if (!valid_signature(&p.recipient, &p.signature, &p_hash)) {
        e.code = E_UNAUTHORIZED;
        e.msg = "ask_remote() :: Fake Signature";
        return;
    }

    // Zero out the sig so local can sign it...
    // isn't mandatory, but whatever
    memset(&p.signature, 0, SIGNATURE_SIZE);


    Msg* m = consume_msg(free_out_msgs_);
    if (!m) {
        e.code = E_INTERNAL;
        e.msg = "ask_remote() :: too_main_ no msgs.";
        return;
    }

    m->priority = PRIORITY_WORK;
    m->too = ACTOR_DB;
    m->code = DB_PERM_INSERT;
    m->data = grab_buff(buffers_, PERMISSION_MAX_SIZE);
    vec_grow_by(m->data, marshal_perm(m->data->c, &p));

    new_pending_perm(p_hash);
};


static constexpr unsigned char REVOKE{ 113 };

void FS::revoke_local(const Msg* msg, Error& e) {

    Perm p{};
    size_t permission_size = unmarshal_perm(msg->data->c, vec_remaining(msg->data), &p);
    if (!permission_size ||
        vec_remaining(msg->data) < permission_size + SIGNATURE_SIZE) {
        e.code = E_MALFORMED;
        e.msg = "revoke_local() :: malformed permission";
        return;
    }
    msg->data->c += permission_size;

    HashT p_hash = hash_perm(&p);

    if (!locals_.by_key.contains(p.recipient)) {
        e.code = E_NOTLOCAL;
        e.msg = "revoke_local() :: Not Local ";
        e.key = p.giver;
        return;
    }


    Hasher h = new_hasher();
    hash_update(&h, p_hash.b, HASH_SIZE);
    hash_update(&h, &REVOKE, 1);
    HashT revoke_hash = hash_finalize(&h);

    Signature sig;
    vec_read(msg->data, sig.b, SIGNATURE_SIZE);

    if (!valid_signature(&p.giver, &sig, &revoke_hash)) {
        e.code = E_UNAUTHORIZED;
        e.msg = "revoke_local() :: Fake Signature";
        return;
    }

    auto txn = start_txn(db_);
    e.r = del(db_, p_hash.b, HASH_SIZE, txn);
    end_txn(db_, txn, e.r);
    if (e.r != 0) {
        e.code = E_PERM_NOT_EXIST;
        e.msg = "revoke_local() :: Del perm :: Not Exist";
        return;
    }

    Msg* m = consume_msg(free_out_msgs_);
    if (!m) {
        e.code = E_INTERNAL;
        e.msg = "revoke_local() :: too_main_ no msgs.";
        return;
    }
    m->priority = PRIORITY_WORK;
    m->too = ACTOR_P2P;
    m->code = P2P_BROADCAST;
    m->data = grab_buff(buffers_, 
        sizeof(PktCode) + sizeof(Actors) + 
        sizeof(uint64_t) + (KEY_SIZE * 1) + 
        PERMISSION_MAX_SIZE + SIGNATURE_SIZE
    );
    FS_PATH p1 = FS_REVOKE;
    Actors dst = ACTOR_FS;
    uint64_t recip_count = 1;

    vec_write(m->data, &p1, sizeof(FS_PATH));
    vec_write(m->data, &dst, sizeof(Actors));
    vec_write(m->data, &recip_count, sizeof(uint64_t));
    vec_write(m->data, p.recipient.b, KEY_SIZE);

    vec_grow_by(m->data, marshal_perm(m->data->c, &p));
    vec_write(m->data, sig.b, SIGNATURE_SIZE);

}

/// Remote notifies us they revoked a permission we had.
void FS::revoke_remote(const Msg* msg, Error& e) {

    Perm p{};
    size_t permission_size = unmarshal_perm(msg->data->c, vec_remaining(msg->data), &p);
    if (!permission_size ||
        vec_remaining(msg->data) < permission_size + SIGNATURE_SIZE) {
        e.code = E_MALFORMED;
        e.msg = "revoke_remote() :: malformed permission";
        return;
    }
    msg->data->c += permission_size;

    HashT p_hash = hash_perm(&p);

    if (!locals_.by_key.contains(p.recipient)) {
        e.code = E_NOTLOCAL;
        e.msg = "revoke_remote() :: Not Local";
        e.key = p.giver;
        return;
    }


    Hasher h = new_hasher();
    hash_update(&h, p_hash.b, HASH_SIZE);
    hash_update(&h, &REVOKE, 1);
    HashT revoke_hash = hash_finalize(&h);

    Signature sig;
    vec_read(msg->data, sig.b, SIGNATURE_SIZE);

    if (!valid_signature(&p.giver, &sig, &revoke_hash)) {
        e.code = E_UNAUTHORIZED;
        e.msg = "revoke_remote() :: Fake Signature";
        return;
    }

    auto txn = start_txn(db_);
    e.r = del(db_, p_hash.b, HASH_SIZE, txn);
    end_txn(db_, txn, e.r);
    if (e.r != 0) {
        e.code = E_PERM_NOT_EXIST;
        e.msg = "revoke_remote() :: Del perm :: Not Exist";
        return;
    }
};



/// Local denies a give permission, meaning delete local copy.
/// In case of accept no action is needed. 
/// Perms are by default accepted.
void FS::settle_local(const Msg* msg, Error& e) {

    Perm p{};
    size_t permission_size = unmarshal_perm(msg->data->c, vec_remaining(msg->data), &p);
    if (!permission_size ||
        vec_remaining(msg->data) < permission_size + 1 + SIGNATURE_SIZE) {
        e.code = E_MALFORMED;
        e.msg = "settle_local() :: malformed permission";
        return;
    }
    msg->data->c += permission_size;

    HashT p_hash = hash_perm(&p);

    // ENSURE WE SENT AND CURRENTLY HOLD THE PERMISSION
    if (!locals_.by_key.contains(p.recipient)) {
        e.code = E_NOTLOCAL;
        e.msg = "settle_local() :: Not Local";
        e.key = p.giver;
        return;
    }

    // Extract whether the recipient has accepted the permission
    uint8_t flags;
    vec_read(msg->data, &flags, sizeof(uint8_t));

    Hasher h = new_hasher();
    hash_update(&h, p_hash.b, HASH_SIZE);
    hash_update(&h, &flags, sizeof(uint8_t));
    HashT accept_hash = hash_finalize(&h);

    Signature sig;
    vec_read(msg->data, sig.b, SIGNATURE_SIZE);

    if (!valid_signature(&p.recipient, &sig, &accept_hash)) {
        e.code = E_UNAUTHORIZED;
        e.msg = "settle_local() :: Fake Signature";
        return;
    }


    int mcode = NOTI_DECLINED;
    if ((flags & ACCEPTED) == ACCEPTED) {
        auto txn = start_txn(db_);
        e.r = put(db_, p_hash.b, HASH_SIZE, p_hash.b, HASH_SIZE, txn);
        end_txn(db_, txn, e.r);
        if (e.r != 0) {
            e.code = E_INTERNAL;
            e.msg = "settle() :: Put perm hash";
            return;
        }
        mcode = NOTI_ACCEPTED;
    }

    Msg* m = consume_msg(free_out_msgs_);
    if (!m) {
        e.code = E_INTERNAL;
        e.msg = "settle_local() :: too_main_ no msgs.";
        return;
    }
    m->priority = PRIORITY_WORK;
    m->too = ACTOR_P2P;
    m->code = ACTOR_FS;
    m->data = grab_buff(
        buffers_, sizeof(FS_PATH) + PERMISSION_MAX_SIZE + sizeof(flags) + SIGNATURE_SIZE
    );

    FS_PATH p1 = FS_SETTLE;
    vec_write(m->data, &p1, sizeof(FS_PATH));
    vec_grow_by(m->data, marshal_perm(m->data->c, &p));
    vec_write(m->data, &flags, sizeof(uint8_t));
    vec_write(m->data, sig.b, SIGNATURE_SIZE);
};

std::array<uint8_t, 1 + HASH_SIZE> permission_registry_key(const Key& owner, const HashT& hash) {
    Hasher hasher = new_hasher();
    hash_update(&hasher, owner.b, KEY_SIZE);
    hash_update(&hasher, hash.b, HASH_SIZE);
    HashT scoped = hash_finalize(&hasher);

    // Prefix separates this registry from the older 32-byte FS keys.
    std::array<uint8_t, 1 + HASH_SIZE> key{'P'};
    memcpy(key.data() + 1, scoped.b, HASH_SIZE);
    return key;
}

BlobReply FS::handle_permission_batch(const Msg& msg) {
    const Vec* input = msg.data;
    if (!msg.id || !input || !input->b || input->len > input->cap ||
        input->len < HASH_BATCH_REQUEST_BASE_SIZE || input->len > PERMISSION_BATCH_MAX_SIZE ||
        input->b[2] != 0) {
        return {FS_BLOB_FAILED};
    }

    auto kind = static_cast<RequestKind>(input->b[3]);
    if (kind != REQUEST_NEW_PERMISSIONS && kind != REQUEST_REVOKE_PERMISSIONS) {
        return {FS_BLOB_FAILED};
    }

    HashT hashes[PERMISSION_BATCH_MAX_COUNT];
    Request request{};
    request.data.hash_batch.hashes = hashes;
    request.data.hash_batch.capacity = PERMISSION_BATCH_MAX_COUNT;

    // Reserve the reply before applying any mutation.
    Vec* reply = grab_buff(buffers_, HASH_BATCH_RESPONSE_SIZE);
    if (!reply) {
        return {FS_BLOB_FAILED};
    }

    HashBatchStatus status = HASH_BATCH_REJECTED;
    const HashBatch& batch = request.data.hash_batch;
    MDB_txn* txn;
    if (parse_request(&request, input->b, input->len) == 0 && batch.count &&
        locals_.by_key.contains(batch.owner) && valid_hash_batch_request(&request) &&
        mdb_txn_begin(db_->env_, nullptr, 0, &txn) == 0) {
        int result = 0;
        for (uint32_t i = 0; i < batch.count && result == 0; ++i) {
            auto key = permission_registry_key(batch.owner, hashes[i]);
            if (kind == REQUEST_NEW_PERMISSIONS) {
                result = put(db_, key.data(), key.size(), key.data(), 0, txn);
            } else {
                result = del(db_, key.data(), key.size(), txn);
                if (result == MDB_NOTFOUND) {
                    result = 0;
                }
            }
        }
        if (result != 0) {
            mdb_txn_abort(txn);
        } else if (mdb_txn_commit(txn) == 0) {
            status = HASH_BATCH_APPLIED;
        }
    }

    vec_grow_by(reply, marshal_hash_batch_response(reply->b, kind, status));
    return {FS_BLOB_REPLY, reply};
}

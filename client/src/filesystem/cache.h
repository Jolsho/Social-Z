/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#pragma once

#include "sz_client/storage.h"
#include "sz_common/hashtable.h"

typedef enum FileCacheState {
    CACHE_AVAILABLE,
    CACHE_WRITING,
    CACHE_REMOVING,
    CACHE_BLOCKED, // Failed deletion; retry before reusing this hash.
    CACHE_MISSING, // Unexpected miss; release remaining readers before forgetting it.
} FileCacheState;

typedef struct FileCacheEntry {
    uint64_t size, used;
    size_t pins;
    FileCacheState state;
} FileCacheEntry;

typedef struct FileCache {
    HashTable entries;
    uint64_t bytes, budget, clock;
} FileCache;

int file_cache_init(FileCache* cache, uint64_t budget);
void file_cache_destroy(FileCache* cache);

// Synchronous membership check. Pending publication/deletion is never a hit.
bool file_cache_contains(const FileCache* cache, const HashT* hash);
bool file_cache_pin(FileCache* cache, const HashT* hash);
void file_cache_release(FileCache* cache, const HashT* hash, bool missing);

// Reserve metadata and budget before submitting commit; completion publishes or rolls back.
StorageResult file_cache_reserve_commit(FileCache* cache, const HashT* hash, uint64_t size);
void file_cache_complete_commit(FileCache* cache, const HashT* hash, bool success);

bool file_cache_begin_remove(FileCache* cache, const HashT* hash);
void file_cache_complete_remove(FileCache* cache, const HashT* hash, bool success);
bool file_cache_lru(const FileCache* cache, HashT* hash);

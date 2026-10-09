/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#include "filesystem/cache.h"

int file_cache_init(FileCache* cache, uint64_t budget) {
    *cache = (FileCache){.budget = budget};
    return ht_setup(&cache->entries, NULL, sizeof(FileCacheEntry), 128);
}

void file_cache_destroy(FileCache* cache) {
    ht_destroy(&cache->entries);
    *cache = (FileCache){0};
}

bool file_cache_contains(const FileCache* cache, const HashT* hash) {
    const FileCacheEntry* entry = ht_const_lookup(&cache->entries, (HashT*)hash);
    return entry && entry->state == CACHE_AVAILABLE;
}

bool file_cache_pin(FileCache* cache, const HashT* hash) {
    FileCacheEntry* entry = ht_lookup(&cache->entries, (HashT*)hash);
    if (!entry || entry->state != CACHE_AVAILABLE) {
        return false;
    }

    entry->pins++;
    entry->used = ++cache->clock;
    return true;
}

void file_cache_release(FileCache* cache, const HashT* hash, bool missing) {
    FileCacheEntry* entry = ht_lookup(&cache->entries, (HashT*)hash);
    assert(entry && entry->pins);
    entry->pins--;
    if (missing) {
        entry->state = CACHE_MISSING;
    }

    if (entry->state == CACHE_MISSING && !entry->pins) {
        cache->bytes -= entry->size;
        ht_erase(&cache->entries, (HashT*)hash);
    }
}

StorageResult file_cache_reserve_commit(FileCache* cache, const HashT* hash, uint64_t size) {
    FileCacheEntry* entry = ht_lookup(&cache->entries, (HashT*)hash);
    if (entry) {
        // Immutable duplicate commits reuse the entry and pin it against eviction.
        return file_cache_pin(cache, hash) ? STORAGE_OK : STORAGE_ERROR;
    }
    if (size > cache->budget - cache->bytes) {
        return STORAGE_FULL;
    }

    // The shared hash table is fixed-capacity. Grow metadata without moving file sessions.
    if (cache->entries.size == cache->entries.cap) {
        HashTable larger;
        if (cache->entries.cap > SIZE_MAX / 2 ||
            ht_setup(&larger, NULL, sizeof(FileCacheEntry), cache->entries.cap * 2) != HT_SUCCESS) {
            return STORAGE_ERROR;
        }

        for (size_t i = 0; i < cache->entries.base_cap; i++) {
            for (HTNode* node = cache->entries.nodes[i]; node; node = node->next) {
                ht_insert(&larger, &node->key, node->value);
            }
        }
        ht_destroy(&cache->entries);
        cache->entries = larger;
    }

    entry = ht_reserve(&cache->entries, (HashT*)hash);
    if (!entry) {
        return STORAGE_ERROR;
    }
    *entry = (FileCacheEntry){.size = size, .state = CACHE_WRITING};
    cache->bytes += size;
    return STORAGE_OK;
}

void file_cache_complete_commit(FileCache* cache, const HashT* hash, bool success) {
    FileCacheEntry* entry = ht_lookup(&cache->entries, (HashT*)hash);
    assert(entry);
    if (entry->state != CACHE_WRITING) {
        if (success) {
            entry->state = CACHE_AVAILABLE;
            entry->used = ++cache->clock;
        }
        file_cache_release(cache, hash, false);
        return;
    }

    if (success) {
        entry->state = CACHE_AVAILABLE;
        entry->used = ++cache->clock;
    } else {
        cache->bytes -= entry->size;
        ht_erase(&cache->entries, (HashT*)hash);
    }
}

bool file_cache_begin_remove(FileCache* cache, const HashT* hash) {
    FileCacheEntry* entry = ht_lookup(&cache->entries, (HashT*)hash);
    if (!entry || entry->pins ||
        (entry->state != CACHE_AVAILABLE && entry->state != CACHE_BLOCKED)) {
        return false;
    }

    entry->state = CACHE_REMOVING;
    return true;
}

void file_cache_complete_remove(FileCache* cache, const HashT* hash, bool success) {
    FileCacheEntry* entry = ht_lookup(&cache->entries, (HashT*)hash);
    assert(entry && entry->state == CACHE_REMOVING);
    if (success) {
        cache->bytes -= entry->size;
        ht_erase(&cache->entries, (HashT*)hash);
    } else {
        entry->state = CACHE_BLOCKED;
    }
}

bool file_cache_lru(const FileCache* cache, HashT* hash) {
    uint64_t oldest = UINT64_MAX;
    bool found = false;
    for (size_t i = 0; i < cache->entries.base_cap; i++) {
        for (HTNode* node = cache->entries.nodes[i]; node; node = node->next) {
            const FileCacheEntry* entry = node->value;
            if (entry->state == CACHE_AVAILABLE && !entry->pins && entry->used < oldest) {
                oldest = entry->used;
                *hash = node->key;
                found = true;
            }
        }
    }
    return found;
}

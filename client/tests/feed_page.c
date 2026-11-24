/*
 * Copyright (c) 2026 Jolsho
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#undef malloc
#undef calloc
#undef free
#include "feed/feed_page_codec.h"
#include <assert.h>
#include <sodium.h>

static const HashT feed_id = {{0x42}};

static size_t allocation_count, fail_at;
static uint8_t* watched_data;
static size_t watched_size;

void* feed_page_test_malloc(size_t size) {
    if (++allocation_count == fail_at) return NULL;
    void* memory = malloc(size);
    return memory;
}

void* feed_page_test_calloc(size_t count, size_t size) {
    return ++allocation_count == fail_at ? NULL : calloc(count, size);
}

void feed_page_test_free(void* memory) {
    if (memory && memory == watched_data) {
        assert(sodium_is_zero(memory, watched_size));
        watched_data = NULL;
    }
    free(memory);
}

static void watch(const FeedPage* page) {
    watched_data = page->posts;
    watched_size = page->cap * POST_SIZE;
}

static void write_post(uint8_t* bytes, uint8_t origin) {
    memset(bytes, origin, KEY_SIZE);
    memset(bytes + POST_PACKAGE_HASH_OFFSET, 0xcc, HASH_SIZE);
    memset(bytes + POST_PACKAGE_KEY_OFFSET, 0xdd, KEY_SIZE);
    memset(bytes + POST_NUMBER_OFFSET, 0, 8);
    memset(bytes + POST_PACKAGE_LABEL_OFFSET, 0xee, HASH_SIZE);
}

static void metadata_and_wire(void) {
    FeedPage page = {0}, parsed = {0};
    assert(POST_SIZE == 136);
    assert(feed_page_init(&page, UINT64_C(0x1112131415161718)) == FEED_PAGE_OK);
    page.next_post_number = UINT64_C(0x2122232425262728);
    uint8_t posts[2 * POST_SIZE];
    write_post(posts, 0xaa);
    write_post(posts + POST_SIZE, 0xbb);
    assert(feed_page_append_new_post(&page, posts) == FEED_PAGE_OK);
    assert(feed_page_append_new_post(&page, posts + POST_SIZE) == FEED_PAGE_OK);
    const uint8_t first_number[] = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28};
    memcpy(posts + POST_NUMBER_OFFSET, first_number, sizeof(first_number));
    memcpy(posts + POST_SIZE + POST_NUMBER_OFFSET, first_number, sizeof(first_number));
    posts[POST_SIZE + POST_PACKAGE_LABEL_OFFSET - 1] = 0x29;

    uint8_t bytes[FEED_PAGE_MAX_SIZE];
    size_t size;
    assert(marshal_feed_page(bytes, sizeof(bytes), &size, &page, &feed_id) == FEED_PAGE_OK);
    assert(size == FEED_PAGE_HEADER_SIZE + sizeof(posts));
    const uint8_t header[] = {
        0, 1, 0, 3,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0, 0, 0, 2,
        0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2a,
    };
    assert(memcmp(bytes, header, sizeof(header)) == 0);
    assert(memcmp(bytes + FEED_PAGE_HEADER_SIZE, posts, sizeof(posts)) == 0);
    assert(parse_feed_page(&parsed, bytes, size, &feed_id) == FEED_PAGE_OK);
    memset(bytes, 0, size);
    assert(parsed.page_number == page.page_number && parsed.size == 2);
    assert(parsed.next_post_number == UINT64_C(0x212223242526272a));
    assert(memcmp(parsed.posts, posts, sizeof(posts)) == 0);

    uint8_t* view;
    assert(feed_page_get_post(&parsed, 1, &view) == FEED_PAGE_OK);
    Key origin, key;
    HashT hash, label;
    post_get_originator(view, &origin);
    post_get_package_hash(view, &hash);
    post_get_package_key(view, &key);
    post_get_package_label(view, &label);
    assert(memcmp(origin.b, posts + POST_SIZE, KEY_SIZE) == 0);
    assert(memcmp(hash.b, posts + POST_PACKAGE_HASH_OFFSET, HASH_SIZE) == 0);
    assert(memcmp(key.b, posts + POST_PACKAGE_KEY_OFFSET, KEY_SIZE) == 0);
    assert(memcmp(label.b, posts + POST_PACKAGE_LABEL_OFFSET, HASH_SIZE) == 0);
    assert(post_get_number(view) == UINT64_C(0x2122232425262729));

    // Parsing can replace its own old allocation after copying the borrowed input.
    assert(marshal_feed_page(bytes, sizeof(bytes), &size, &parsed, &feed_id) == FEED_PAGE_OK);
    assert(page.cap * POST_SIZE >= size);
    memcpy(page.posts, bytes, size);
    watch(&page);
    assert(parse_feed_page(&page, page.posts, size, &feed_id) == FEED_PAGE_OK);
    assert(watched_data == NULL);
    assert(memcmp(page.posts, posts, sizeof(posts)) == 0);
    watch(&parsed);
    feed_page_destroy(&parsed);
    assert(watched_data == NULL);
    feed_page_destroy(&page);
}

static void rejected(FeedPage* page, const uint8_t* bytes, size_t size) {
    FeedPage before = *page;
    uint8_t post[POST_SIZE];
    memcpy(post, page->posts, sizeof(post));
    assert(parse_feed_page(page, bytes, size, &feed_id) == FEED_PAGE_ERR);
    assert(page->page_number == before.page_number && page->cap == before.cap);
    assert(page->posts == before.posts && page->size == before.size);
    assert(memcmp(page->posts, post, sizeof(post)) == 0);
}

static void malformed_and_allocation_failure(void) {
    FeedPage page = {0};
    assert(feed_page_init(&page, 7) == FEED_PAGE_OK);
    uint8_t post[POST_SIZE];
    write_post(post, 23);
    assert(feed_page_append_posts(&page, post, sizeof(post)) == FEED_PAGE_OK);
    uint8_t bytes[FEED_PAGE_HEADER_SIZE + sizeof(post) + 1];
    size_t size;
    assert(marshal_feed_page(bytes, sizeof(bytes), &size, &page, &feed_id) == FEED_PAGE_OK);
    for (size_t n = 0; n < size; n++) rejected(&page, bytes, n);
    rejected(&page, bytes, size + 1);
    rejected(&page, bytes, FEED_PAGE_MAX_SIZE + 1);
    rejected(&page, NULL, size);
    assert(parse_feed_page(NULL, bytes, size, &feed_id) == FEED_PAGE_ERR);

    const size_t fields[] = {0, 1, 2, 3, 12, 15, 16};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        bytes[fields[i]] ^= 1;
        rejected(&page, bytes, size);
        bytes[fields[i]] ^= 1;
    }
    bytes[1] = 2; // Unsupported versions are still rejected.
    rejected(&page, bytes, size);
    FeedPage empty = {0};
    assert(parse_feed_page(&empty, bytes, FEED_PAGE_HEADER_SIZE, &feed_id) == FEED_PAGE_ERR);
    bytes[1] = 1;

    allocation_count = 0;
    fail_at = 1;
    rejected(&page, bytes, size);
    fail_at = 0;
    uint8_t out[sizeof(bytes)];
    memset(out, 0xa5, sizeof(out));
    size_t unchanged_size = 999;
    assert(marshal_feed_page(out, size - 1, &unchanged_size, &page, &feed_id) == FEED_PAGE_ERR);
    assert(unchanged_size == 999);
    for (size_t i = 0; i < sizeof(out); i++) assert(out[i] == 0xa5);
    size_t saved_size = page.size;
    page.size = page.cap + 1;
    assert(marshal_feed_page(out, sizeof(out), &unchanged_size, &page, &feed_id) == FEED_PAGE_ERR);
    page.size = saved_size;
    assert(feed_page_append_posts(&page, post, sizeof(post) - 1) == FEED_PAGE_ERR);
    assert(page.size == 1);

    uint8_t batch[100 * POST_SIZE];
    for (size_t i = 0; i < 100; i++) write_post(batch + i * POST_SIZE, (uint8_t)i);
    FeedPage before = page;
    allocation_count = 0;
    fail_at = 1; // Growth now needs just one allocation.
    assert(feed_page_append_posts(&page, batch, sizeof(batch)) == FEED_PAGE_ERR);
    fail_at = 0;
    assert(page.posts == before.posts && page.cap == before.cap);
    assert(watched_data == NULL);
    assert(page.size == 1);
    assert(memcmp(page.posts, post, sizeof(post)) == 0);
    feed_page_destroy(&page);
}

static void page_capacity(void) {
    FeedPage page = {0}, parsed = {0};
    assert(feed_page_init(&page, UINT64_MAX) == FEED_PAGE_OK);
    uint8_t bytes[FEED_PAGE_MAX_SIZE];
    size_t size;
    assert(marshal_feed_page(bytes, sizeof(bytes), &size, &page, &feed_id) == FEED_PAGE_OK);
    assert(size == FEED_PAGE_HEADER_SIZE);
    assert(parse_feed_page(&parsed, bytes, size, &feed_id) == FEED_PAGE_OK);
    assert(parsed.size == 0 && parsed.page_number == UINT64_MAX);
    assert(feed_page_append_posts(&parsed, NULL, 0) == FEED_PAGE_OK);

    enum { COUNT = (FEED_PAGE_MAX_SIZE - FEED_PAGE_HEADER_SIZE) / POST_SIZE };
    uint8_t posts[COUNT * POST_SIZE];
    for (size_t i = 0; i < COUNT; i++) write_post(posts + i * POST_SIZE, (uint8_t)i);
    watch(&page); // Growth also wipes the old metadata allocation before releasing it.
    assert(feed_page_append_posts(&page, posts, sizeof(posts)) == FEED_PAGE_OK);
    assert(watched_data == NULL);
    assert(page.size == COUNT && COUNT == 481);
    assert(marshal_feed_page(bytes, sizeof(bytes), &size, &page, &feed_id) == FEED_PAGE_OK);
    assert(size == FEED_PAGE_HEADER_SIZE + sizeof(posts));
    assert(parse_feed_page(&parsed, bytes, size, &feed_id) == FEED_PAGE_OK);
    assert(memcmp(parsed.posts, posts, sizeof(posts)) == 0);
    uint8_t next[POST_SIZE];
    write_post(next, 42);
    FeedPage before = page;
    assert(feed_page_append_new_post(&page, next) == FEED_PAGE_FULL);
    assert(page.page_number == UINT64_MAX && page.size == COUNT);
    assert(page.posts == before.posts && page.cap == before.cap);
    assert(page.next_post_number == before.next_post_number);
    assert(memcmp(page.posts, posts, sizeof(posts)) == 0);

    FeedPage next_page = {0};
    assert(feed_page_init(&next_page, 8) == FEED_PAGE_OK);
    next_page.next_post_number = UINT64_MAX - 1;
    assert(feed_page_append_new_post(&next_page, next) == FEED_PAGE_OK);
    assert(post_get_number(next_page.posts) == UINT64_MAX - 1);
    assert(feed_page_append_new_post(&next_page, next) == FEED_PAGE_ERR);
    assert(next_page.size == 1 && next_page.next_post_number == UINT64_MAX);
    feed_page_destroy(&next_page);
    feed_page_destroy(&parsed);
    feed_page_destroy(&page);
    feed_page_destroy(&page);
}

int main(void) {
    metadata_and_wire();
    malformed_and_allocation_failure();
    page_capacity();
    return 0;
}

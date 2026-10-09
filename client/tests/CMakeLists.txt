set(store_sources
    ../src/utils/store.c ../src/utils/buffers.c
    ../../common/src/structs/hashtable.c ../../common/src/structs/pqueue.c)

sz_add_test(client store_priority store_priority.c ${store_sources})
sz_add_test(client store_eviction store_eviction.c ${store_sources})
sz_add_test(client store_lifecycle store_lifecycle.c ${store_sources})
target_compile_definitions(sz_store_lifecycle_test PRIVATE realloc=store_test_realloc)
sz_add_test(client context context.c
    ../src/networking/context.c ../src/networking/networker.c
    ../src/networking/poll.c ${store_sources})
target_compile_definitions(sz_context_test PRIVATE calloc=context_test_calloc)
sz_add_test(client feed_page_storage feed_page_storage.c ../src/content/feed_page.c)
target_link_libraries(sz_feed_page_storage_test PRIVATE sodium)

sz_add_test(client feed_storage feed_storage.c ../src/content/feed.c ../src/content/feed_page.c)
target_link_libraries(sz_feed_storage_test PRIVATE sodium)
target_compile_definitions(sz_feed_storage_test PRIVATE realloc=feed_test_realloc)
sz_add_test(client account account.c ../src/codec/account.c ../../common/src/requests/requests.c ../src/utils/crypto.c)
target_link_libraries(sz_account_test PRIVATE sodium)
sz_add_test(client blobs blobs.c response_host.c ../src/codec/blob.c ../src/networking/networker.c
    ../src/networking/poll.c
    ../src/networking/context.c ../../common/src/hash/hash.c ${store_sources})
target_link_libraries(sz_blobs_test PRIVATE blake3)
set(client_sources ../src/filesystem/filesystem.c ../src/filesystem/cache.c ../src/client.c
    ../src/content/feed.c ../src/content/feed_page.c
    ../src/operations/blob_file.c ../src/operations/login.c ../src/operations/blob.c ../src/operations/blob_put.c
    ../src/networking/dispatch.c
    ../src/operations/package.c ../src/operations/package_file.c ../src/codec/encrypted_blob_reader.c
    ../src/operations/encrypted_blob.c ../src/operations/feed_page.c ../src/codec/feed_page.c
    ../src/codec/encrypted_blob.c ../src/codec/package.c ../src/content/package.c
    ../src/codec/blob.c ../src/networking/networker.c ../src/networking/context.c
    ../src/networking/poll.c
    ../../common/src/hash/hash.c ../../common/src/requests/requests.c
    ../../common/src/requests/blob.c ../../common/src/crypto/crypto.c
    ../src/codec/account.c ../src/utils/crypto.c ${store_sources})
set(whole_slice_sources ${client_sources} response_host.c)
sz_add_test(client blob_file blob_file.c ${client_sources})
target_link_libraries(sz_blob_file_test PRIVATE blake3 sodium)

sz_add_test(client filesystem filesystem.c ${whole_slice_sources})
target_link_libraries(sz_filesystem_test PRIVATE blake3 sodium)
sz_add_test(client package_prepare package_prepare.c ${whole_slice_sources}
    ../src/operations/package_prepare.c)
target_link_libraries(sz_package_prepare_test PRIVATE blake3 sodium)
list(APPEND client_sources response_host.c storage_host.c)

sz_add_test(client network_poll network_poll.c ${client_sources})
target_link_libraries(sz_network_poll_test PRIVATE blake3 sodium)

sz_add_test(client lifecycle lifecycle.c ${client_sources})
target_link_libraries(sz_lifecycle_test PRIVATE blake3 sodium)
target_compile_definitions(sz_lifecycle_test PRIVATE
    malloc=client_test_malloc calloc=client_test_calloc)

sz_add_test(client login login.c ${client_sources})
target_link_libraries(sz_login_test PRIVATE blake3 sodium)

sz_add_test(client request_lifecycle request_lifecycle.c ${client_sources})
target_link_libraries(sz_request_lifecycle_test PRIVATE blake3 sodium)

sz_add_test(client blob_get blob_get.c ${client_sources})
target_link_libraries(sz_blob_get_test PRIVATE blake3 sodium)

sz_add_test(client blob_put blob_put.c ${client_sources})
target_link_libraries(sz_blob_put_test PRIVATE blake3 sodium)

sz_add_test(client package_get package_get.c ${client_sources})
target_link_libraries(sz_package_get_test PRIVATE blake3 sodium)

sz_add_test(client feed_page_get feed_page_get.c ${client_sources})
target_link_libraries(sz_feed_page_get_test PRIVATE blake3 sodium)

sz_add_test(client feed_page_put feed_page_put.c ${client_sources})
target_link_libraries(sz_feed_page_put_test PRIVATE blake3 sodium)

sz_add_test(client post_publish post_publish.c ${whole_slice_sources}
    ../src/operations/post_publish.c)
target_link_libraries(sz_post_publish_test PRIVATE blake3 sodium)

set_tests_properties(client.store_eviction PROPERTIES TIMEOUT 10)

sz_add_test(client feed_page feed_page.c ../src/codec/feed_page.c ../src/content/feed_page.c)
target_link_libraries(sz_feed_page_test PRIVATE sodium)
target_compile_definitions(sz_feed_page_test PRIVATE
    malloc=feed_page_test_malloc calloc=feed_page_test_calloc free=feed_page_test_free)

sz_add_test(client blob_crypto crypto.c ../src/utils/crypto.c ../src/codec/feed_page.c ../src/content/feed_page.c)
target_link_libraries(sz_blob_crypto_test PRIVATE sodium)

sz_add_test(client encrypted_blob encrypted_blob.c
    ../src/codec/encrypted_blob.c ../src/utils/crypto.c
    ../src/codec/package.c ../src/content/package.c)
target_link_libraries(sz_encrypted_blob_test PRIVATE sodium)

sz_add_test(client encrypted_blob_reader encrypted_blob_reader.c
    ../src/codec/encrypted_blob_reader.c ../src/codec/encrypted_blob.c ../src/utils/crypto.c)
target_link_libraries(sz_encrypted_blob_reader_test PRIVATE sodium)

sz_add_test(client package package.c ../src/codec/package.c ../src/content/package.c)
target_link_libraries(sz_package_test PRIVATE sodium)

sz_add_test(client package_storage package_storage.c ../src/content/package.c ../src/codec/package.c)
target_link_libraries(sz_package_storage_test PRIVATE sodium)
target_compile_definitions(sz_package_storage_test PRIVATE
    calloc=package_test_calloc free=package_test_free)

sz_add_test(client package_encryption package_encryption.c
    ../src/codec/package_encryption.c ../src/codec/package.c ../src/content/package.c
    ../src/codec/encrypted_blob.c ../src/utils/crypto.c ../../common/src/hash/hash.c)
target_link_libraries(sz_package_encryption_test PRIVATE sodium blake3)

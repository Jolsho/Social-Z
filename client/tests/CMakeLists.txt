set(store_sources
    ../src/memory/store.c ../src/memory/buffers.c
    ../../common/src/structs/hashtable.c ../../common/src/structs/pqueue.c)

sz_add_test(client store_priority store_priority.c ${store_sources})
sz_add_test(client store_eviction store_eviction.c ${store_sources})
sz_add_test(client store_lifecycle store_lifecycle.c ${store_sources})
target_compile_definitions(sz_store_lifecycle_test PRIVATE realloc=store_test_realloc)
sz_add_test(client context context.c
    ../src/networking/context.c ../src/networking/networker.c
    ../src/networking/poll.c ${store_sources})
target_compile_definitions(sz_context_test PRIVATE calloc=context_test_calloc)
sz_add_test(client feed_page_storage feed_page_storage.c ../src/feed/feed_page.c)
target_link_libraries(sz_feed_page_storage_test PRIVATE sodium)

sz_add_test(client feed_storage feed_storage.c ../src/feed/feed.c ../src/feed/feed_page.c
    ../src/feed/feed_directory.c ../src/feed/recipient_page.c
    ../../common/src/codec/fs.c ../../common/src/hash/hash.c)
target_link_libraries(sz_feed_storage_test PRIVATE sodium blake3)
target_compile_definitions(sz_feed_storage_test PRIVATE
    realloc=feed_test_realloc calloc=feed_test_calloc)
sz_add_test(client feed_directory feed_directory.c ../src/feed/feed_directory.c)
target_compile_definitions(sz_feed_directory_test PRIVATE malloc=feed_directory_test_malloc)

sz_add_test(client recipient_page recipient_page.c ../src/feed/recipient_page.c
    ../../common/src/codec/fs.c ../../common/src/hash/hash.c)
target_link_libraries(sz_recipient_page_test PRIVATE blake3)
target_compile_definitions(sz_recipient_page_test PRIVATE malloc=recipient_test_malloc)

sz_add_test(client account account.c ../src/account/account.c ../../common/src/requests/requests.c ../src/crypto/crypto.c)
target_link_libraries(sz_account_test PRIVATE sodium)
sz_add_test(client blobs blobs.c response_host.c ../src/blob/blob_transfer.c ../src/networking/networker.c
    ../src/networking/poll.c
    ../src/networking/context.c ../../common/src/hash/hash.c
    ../../common/src/requests/requests.c ${store_sources})
target_link_libraries(sz_blobs_test PRIVATE blake3)
set(client_sources ../src/contacts/pending_contacts.c ../src/contacts/contact_exchange.c
    ../src/inbox/voucher_pages.c ../src/inbox/voucher_page_requests.c ../src/inbox/voucher_ack.c
    ../src/inbox/voucher_page_pass.c ../src/inbox/voucher_recovery.c
    ../src/inbox/inbox.c ../src/inbox/inbox_requests.c ../src/inbox/inbox_submit.c ../src/inbox/inbox_reply_pass.c
    ../../common/src/codec/inbox.c ../../common/src/requests/inbox.c
    ../src/feed/voucher_queue.c ../src/feed/voucher.c ../src/feed/voucher_receive.c
    ../src/feed/feed_post_save.c ../src/feed/post_open.c
    ../../common/src/requests/voucher_batch.c
    ../src/feed/recipient_page.c ../src/feed/recipient_page_requests.c
    ../src/feed/recipient_save.c ../src/feed/invitation.c ../../common/src/codec/invitation.c
    ../src/feed/invitation_prepare.c
    ../src/feed/permission_register.c
    ../src/permissions/permission_body.c
    ../src/permissions/permission.c
    ../src/permissions/permission_requests.c
    ../../common/src/requests/hash_batch.c ../src/contacts/contacts.c ../src/contacts/contact_page_codec.c
    ../src/contacts/contact_page_requests.c ../../common/src/codec/fs.c
    ../src/filesystem/filesystem.c ../src/filesystem/cache.c ../src/client.c
    ../src/feed/feed.c ../src/feed/feed_page.c ../src/feed/feed_create.c
    ../src/feed/feed_directory.c ../src/feed/feed_directory_requests.c
    ../src/account/account_put.c ../src/account/login.c
    ../src/blob/blob_get.c ../src/blob/blob_put.c ../src/blob/blob_delete.c ../src/feed/post_publish.c
    ../src/networking/dispatch.c
    ../src/package/package_load.c ../src/crypto/encrypted_blob_reader.c
    ../src/blob/encrypted_blob_load.c ../src/feed/feed_page_requests.c ../src/feed/feed_page_codec.c
    ../src/crypto/encrypted_blob.c ../src/package/package_codec.c ../src/package/package.c
    ../src/blob/blob_transfer.c ../src/networking/networker.c ../src/networking/context.c
    ../src/networking/poll.c
    ../../common/src/hash/hash.c ../../common/src/requests/requests.c
    ../../common/src/requests/blob.c ../../common/src/crypto/crypto.c
    ../src/account/account.c ../src/crypto/crypto.c ${store_sources})
set(whole_slice_sources ${client_sources} response_host.c)
sz_add_test(client package_file package_file.c ${client_sources})
target_link_libraries(sz_package_file_test PRIVATE blake3 sodium)

sz_add_test(client filesystem filesystem.c ${whole_slice_sources})
target_link_libraries(sz_filesystem_test PRIVATE blake3 sodium)
sz_add_test(client package_prepare package_prepare.c ${whole_slice_sources}
    ../src/package/package_prepare.c)
target_link_libraries(sz_package_prepare_test PRIVATE blake3 sodium)
list(APPEND client_sources response_host.c storage_host.c)

sz_add_test(client feed_directory_requests feed_directory_requests.c ${client_sources})
target_link_libraries(sz_feed_directory_requests_test PRIVATE blake3 sodium)
sz_add_test(client feed_create feed_create.c ${client_sources})
target_link_libraries(sz_feed_create_test PRIVATE blake3 sodium)

sz_add_test(client network_poll network_poll.c ${client_sources})
target_link_libraries(sz_network_poll_test PRIVATE blake3 sodium)

sz_add_test(client lifecycle lifecycle.c ${client_sources})
target_link_libraries(sz_lifecycle_test PRIVATE blake3 sodium)
target_compile_definitions(sz_lifecycle_test PRIVATE
    malloc=client_test_malloc calloc=client_test_calloc)

sz_add_test(client login login.c ${client_sources})
target_link_libraries(sz_login_test PRIVATE blake3 sodium)

if(TARGET sz_http_actor_test AND TARGET sz_exec)
    # Reuse the Linux node fixture and its common library without building the renderer.
    set(node_client_sources ${client_sources})
    list(FILTER node_client_sources INCLUDE REGEX "^[.][.]/src/")
    target_sources(sz_http_actor_test PRIVATE
        ${node_client_sources} ../src/package/package_prepare.c
        node_login.c node_storage.c response_host.c)
    target_include_directories(sz_http_actor_test PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR} ../src ../include)
    target_compile_definitions(sz_http_actor_test PRIVATE SZ_TEST_CLIENT)
    add_test(NAME client.node_login COMMAND sz_http_actor_test --client-login $<TARGET_FILE:sz_exec>)
    add_test(NAME client.node_package COMMAND sz_http_actor_test --client-package $<TARGET_FILE:sz_exec>)
    add_test(NAME client.node_delete COMMAND sz_http_actor_test --client-delete $<TARGET_FILE:sz_exec>)
    add_test(NAME client.node_publish COMMAND sz_http_actor_test --client-publish $<TARGET_FILE:sz_exec>)
    set_tests_properties(
        client.node_login client.node_package client.node_delete client.node_publish
        PROPERTIES LABELS "client;node" TIMEOUT 15)
endif()

sz_add_test(client request_lifecycle request_lifecycle.c ${client_sources})
target_link_libraries(sz_request_lifecycle_test PRIVATE blake3 sodium)

sz_add_test(client blob_get blob_get.c ${client_sources})
target_link_libraries(sz_blob_get_test PRIVATE blake3 sodium)

sz_add_test(client blob_put blob_put.c ${client_sources})
target_link_libraries(sz_blob_put_test PRIVATE blake3 sodium)

sz_add_test(client blob_delete blob_delete.c ${client_sources})
target_link_libraries(sz_blob_delete_test PRIVATE blake3 sodium)

sz_add_test(client account_put account_put.c ${client_sources})
target_link_libraries(sz_account_put_test PRIVATE blake3 sodium)

sz_add_test(client feed_page_get feed_page_get.c ${client_sources})
target_link_libraries(sz_feed_page_get_test PRIVATE blake3 sodium)

sz_add_test(client feed_page_put feed_page_put.c ${client_sources})
target_link_libraries(sz_feed_page_put_test PRIVATE blake3 sodium)

sz_add_test(client post_publish post_publish.c ${whole_slice_sources})
target_link_libraries(sz_post_publish_test PRIVATE blake3 sodium)

set_tests_properties(client.store_eviction PROPERTIES TIMEOUT 10)

sz_add_test(client feed_page feed_page.c ../src/feed/feed_page_codec.c ../src/feed/feed_page.c)
target_link_libraries(sz_feed_page_test PRIVATE sodium)
target_compile_definitions(sz_feed_page_test PRIVATE
    malloc=feed_page_test_malloc calloc=feed_page_test_calloc free=feed_page_test_free)

sz_add_test(client blob_crypto crypto.c ../src/crypto/crypto.c ../src/feed/feed_page_codec.c ../src/feed/feed_page.c)
target_link_libraries(sz_blob_crypto_test PRIVATE sodium)

sz_add_test(client encrypted_blob encrypted_blob.c
    ../src/crypto/encrypted_blob.c ../src/crypto/crypto.c
    ../src/package/package_codec.c ../src/package/package.c)
target_link_libraries(sz_encrypted_blob_test PRIVATE sodium)

sz_add_test(client encrypted_blob_reader encrypted_blob_reader.c
    ../src/crypto/encrypted_blob_reader.c ../src/crypto/encrypted_blob.c ../src/crypto/crypto.c)
target_link_libraries(sz_encrypted_blob_reader_test PRIVATE sodium)

sz_add_test(client permission_body permission_body.c ../src/permissions/permission_body.c
    ../src/crypto/crypto.c ../../common/src/crypto/crypto.c
    ../../common/src/codec/fs.c ../../common/src/hash/hash.c)
target_link_libraries(sz_permission_body_test PRIVATE sodium blake3)

sz_add_test(client feed_invitation feed_invitation.c ../src/feed/invitation.c
    ../../common/src/codec/invitation.c
    ../src/permissions/permission_body.c ../src/crypto/crypto.c
    ../../common/src/codec/fs.c ../../common/src/crypto/crypto.c ../../common/src/hash/hash.c)
target_link_libraries(sz_feed_invitation_test PRIVATE sodium blake3)

sz_add_test(client voucher voucher.c ../src/feed/voucher.c ../src/crypto/crypto.c
    ../../common/src/codec/fs.c ../../common/src/crypto/crypto.c ../../common/src/hash/hash.c)
target_link_libraries(sz_voucher_test PRIVATE sodium blake3)

sz_add_test(client voucher_receive voucher_receive.c ${client_sources})
target_link_libraries(sz_voucher_receive_test PRIVATE sodium blake3)

sz_add_test(client feed_post_save feed_post_save.c ${client_sources})
target_link_libraries(sz_feed_post_save_test PRIVATE sodium blake3)
target_compile_definitions(sz_feed_post_save_test PRIVATE calloc=feed_post_test_calloc)

sz_add_test(client package package.c ../src/package/package_codec.c ../src/package/package.c)
target_link_libraries(sz_package_test PRIVATE sodium)

sz_add_test(client package_storage package_storage.c ../src/package/package.c ../src/package/package_codec.c)
target_link_libraries(sz_package_storage_test PRIVATE sodium)
target_compile_definitions(sz_package_storage_test PRIVATE
    calloc=package_test_calloc free=package_test_free)

sz_add_test(client contacts contacts.c ../src/contacts/contacts.c
    ../src/contacts/contact_page_codec.c ../../common/src/codec/fs.c
    ../../common/src/hash/hash.c)
target_link_libraries(sz_contacts_test PRIVATE blake3)
target_compile_definitions(sz_contacts_test PRIVATE
    malloc=contact_test_malloc calloc=contact_test_calloc realloc=contact_test_realloc)

sz_add_test(client contact_page_get contact_page_get.c ${client_sources})
target_link_libraries(sz_contact_page_get_test PRIVATE sodium blake3)

sz_add_test(client contact_page_put contact_page_put.c ${client_sources})
target_link_libraries(sz_contact_page_put_test PRIVATE sodium blake3)

sz_add_test(client permission_requests permission_requests.c ${client_sources})
target_link_libraries(sz_permission_requests_test PRIVATE sodium blake3)

sz_add_test(client permission permission.c ../src/permissions/permission.c
    ../../common/src/codec/fs.c ../../common/src/crypto/crypto.c ../../common/src/hash/hash.c)
target_link_libraries(sz_permission_test PRIVATE sodium blake3)

sz_add_test(client contact_exchange contact_exchange.c ${client_sources})
target_link_libraries(sz_contact_exchange_test PRIVATE sodium blake3)

sz_add_test(client recipient_page_requests recipient_page_requests.c ${client_sources})
target_link_libraries(sz_recipient_page_requests_test PRIVATE sodium blake3)

sz_add_test(client recipient_save recipient_save.c ${client_sources})
target_link_libraries(sz_recipient_save_test PRIVATE sodium blake3)

sz_add_test(client feed_permission_register feed_permission_register.c ${client_sources})
target_link_libraries(sz_feed_permission_register_test PRIVATE sodium blake3)

sz_add_test(client contact_remove contact_remove.c ../src/contacts/contact_remove.c ${client_sources})
target_link_libraries(sz_contact_remove_test PRIVATE sodium blake3)

sz_add_test(client voucher_queue voucher_queue.c ${client_sources})
target_link_libraries(sz_voucher_queue_test PRIVATE sodium blake3)

sz_add_test(client inbox_pages inbox_pages.c ${client_sources})
target_link_libraries(sz_inbox_pages_test PRIVATE sodium blake3)
target_compile_definitions(sz_inbox_pages_test PRIVATE realloc=inbox_test_realloc)

sz_add_test(client voucher_pages voucher_pages.c ${client_sources})
target_link_libraries(sz_voucher_pages_test PRIVATE sodium blake3)
target_compile_definitions(sz_voucher_pages_test PRIVATE
    malloc=voucher_test_malloc realloc=voucher_test_realloc)

sz_add_test(client voucher_ack voucher_ack.c ${client_sources})
target_link_libraries(sz_voucher_ack_test PRIVATE sodium blake3)

sz_add_test(client voucher_page_pass voucher_page_pass.c ${client_sources})
target_link_libraries(sz_voucher_page_pass_test PRIVATE sodium blake3)

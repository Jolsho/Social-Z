## COMPONENTS ##################################

option(EXECUTABLE   "Default Build"     ON)
option(DB           "Add DB Actor"      OFF)
option(FS           "Add storage actor" OFF)
option(LOG          "Add LOG Actor"     OFF)
option(P2P          "Add P2P Actor"     OFF)
option(LEDGER       "Add Ledger Actor"  OFF)
option(PROXY        "Add PROXY Actor"   OFF)
option(HTTP         "Add loopback HTTP actor" OFF)


if(EXECUTABLE)
    set(DB          ON CACHE BOOL "" FORCE)
    set(FS          ON CACHE BOOL "" FORCE)
    set(LOG         ON CACHE BOOL "" FORCE)
    set(P2P         ON CACHE BOOL "" FORCE)
    set(LEDGER      ON CACHE BOOL "" FORCE)
endif()

include(${CMAKE_CURRENT_SOURCE_DIR}/Dependencies.cmake)

if(HTTP)
    if(NOT FS)
        message(FATAL_ERROR "The HTTP actor requires the storage actor")
    endif()
    set(LLHTTP_BUILD_SHARED_LIBS OFF)
    set(LLHTTP_BUILD_STATIC_LIBS ON)
    FetchContent_Declare(llhttp
        URL https://codeload.github.com/nodejs/llhttp/tar.gz/refs/tags/release/v9.4.3
    )
    FetchContent_MakeAvailable(llhttp)
endif()


## CORE ##################################

file(GLOB RUNTIME_SRCS CONFIGURE_DEPENDS "runtime/*.c" "runtime/*.cpp")
file(GLOB UTIL_SRCS CONFIGURE_DEPENDS "utils/src/*.c")

add_library(node STATIC ${RUNTIME_SRCS} ${UTIL_SRCS})

set_target_properties(node PROPERTIES OUTPUT_NAME "sz_node")

target_include_directories(node
    PUBLIC 
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/utils/include
)

target_link_libraries(node PRIVATE common liblmdb sqlite blst)

if(HTTP)
    find_package(Threads REQUIRED)
    target_sources(node PRIVATE
        http/server.cpp http/request.cpp http/response.cpp http/storage.cpp
    )
    target_link_libraries(node PRIVATE llhttp_static Threads::Threads)
endif()

install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/include/sz_node/ DESTINATION include/sz_node)


## DATA BASE ################
if(DB)
    file(GLOB_RECURSE DB_SOURCES CONFIGURE_DEPENDS "db/src/*.cpp")
    target_sources(node PRIVATE ${DB_SOURCES})
    target_include_directories(node 
        PUBLIC 
            ${CMAKE_CURRENT_SOURCE_DIR}/db/include

        PRIVATE 
            ${CMAKE_CURRENT_SOURCE_DIR}/db/src
    )
    install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/db/include/sz_node/db.h DESTINATION include/sz_node)
endif()


## STORAGE ####################
if(FS)
    file(GLOB STORAGE_SOURCES CONFIGURE_DEPENDS "storage/*.cpp")
    target_sources(node PRIVATE ${STORAGE_SOURCES})
endif()


## Peer 2 Peer Networker ################
if(P2P)
    file(GLOB P2P_SOURCES CONFIGURE_DEPENDS "p2p/*.cpp")
    file(GLOB PEER_SOURCES CONFIGURE_DEPENDS "peer/*.cpp")
    target_sources(node PRIVATE ${P2P_SOURCES} ${PEER_SOURCES})
    target_include_directories(node PRIVATE p2p)
    find_package(Threads REQUIRED)
    target_link_libraries(node PRIVATE Threads::Threads)
endif()


## LOGGER ################
if(LOG)
    file(GLOB LOG_SOURCES CONFIGURE_DEPENDS "log/*.cpp")
    target_sources(node PRIVATE ${LOG_SOURCES})
endif()


install(TARGETS node
    ARCHIVE DESTINATION lib
)


if(EXECUTABLE)
    add_executable(sz_exec main.cpp config.cpp)

    target_include_directories(sz_exec PRIVATE utils/include)
    target_link_libraries(sz_exec PRIVATE common node)
    if(HTTP)
        target_compile_definitions(sz_exec PRIVATE SZ_NODE_HTTP)
    endif()

    set_target_properties(sz_exec PROPERTIES
        OUTPUT_NAME "socialz"
        OUTPUT_NAME_DEBUG "socialz"
    )
    install(TARGETS sz_exec RUNTIME DESTINATION bin)
endif()


configure_file(
    sz.pc.in
    ${CMAKE_BINARY_DIR}/sz.pc
    @ONLY
)

install(
    FILES ${CMAKE_BINARY_DIR}/sz.pc
    DESTINATION lib/pkgconfig
)


if(BUILD_TESTING AND HTTP AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(sz_http_actor_test tests/http_actor.cpp)
    target_compile_options(sz_http_actor_test PRIVATE -UNDEBUG)
    target_include_directories(sz_http_actor_test PRIVATE utils/include)
    target_link_libraries(sz_http_actor_test PRIVATE node common liblmdb)
    add_test(NAME node.http_actor COMMAND sz_http_actor_test)
    set_tests_properties(node.http_actor PROPERTIES LABELS node TIMEOUT 15)
    if(EXECUTABLE)
        add_dependencies(sz_http_actor_test sz_exec)
        add_test(NAME node.http_executable COMMAND sz_http_actor_test $<TARGET_FILE:sz_exec>)
        set_tests_properties(node.http_executable PROPERTIES LABELS node TIMEOUT 15)
    endif()
endif()

if(BUILD_TESTING AND P2P AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(sz_peer_packet_test tests/peer_packet.cpp)
    target_include_directories(sz_peer_packet_test PRIVATE p2p utils/include)
    target_compile_options(sz_peer_packet_test PRIVATE -UNDEBUG)
    target_link_libraries(sz_peer_packet_test PRIVATE node common sodium)
    add_test(NAME node.peer_packet COMMAND sz_peer_packet_test)
    set_tests_properties(node.peer_packet PROPERTIES LABELS node TIMEOUT 15)

    add_executable(sz_peer_request_test tests/peer_requests.cpp)
    target_include_directories(sz_peer_request_test PRIVATE peer p2p utils/include)
    target_compile_options(sz_peer_request_test PRIVATE -UNDEBUG)
    target_link_libraries(sz_peer_request_test PRIVATE node common sodium)
    add_test(NAME node.peer_requests COMMAND sz_peer_request_test)
    set_tests_properties(node.peer_requests PROPERTIES LABELS node TIMEOUT 15)
endif()

if(BUILD_TESTING AND FS AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    find_package(Threads REQUIRED)
    add_executable(sz_fs_actor_test tests/fs_actor.cpp)
    target_include_directories(sz_fs_actor_test PRIVATE utils/include)
    target_compile_options(sz_fs_actor_test PRIVATE -UNDEBUG)
    target_link_libraries(sz_fs_actor_test PRIVATE node common Threads::Threads)
    add_test(NAME node.fs_actor COMMAND sz_fs_actor_test)
    set_tests_properties(node.fs_actor PROPERTIES LABELS node TIMEOUT 15)

    add_executable(sz_fs_blob_test tests/fs_blob.cpp)
    target_include_directories(sz_fs_blob_test PRIVATE storage utils/include)
    target_compile_options(sz_fs_blob_test PRIVATE -UNDEBUG)
    target_link_libraries(sz_fs_blob_test PRIVATE node common Threads::Threads)
    add_test(NAME node.fs_blob COMMAND sz_fs_blob_test)
    set_tests_properties(node.fs_blob PROPERTIES LABELS node TIMEOUT 20)

    add_executable(sz_fs_inbox_test tests/fs_inbox.cpp)
    target_include_directories(sz_fs_inbox_test PRIVATE storage utils/include)
    target_compile_options(sz_fs_inbox_test PRIVATE -UNDEBUG)
    target_link_libraries(sz_fs_inbox_test PRIVATE node common liblmdb)
    add_test(NAME node.fs_inbox COMMAND sz_fs_inbox_test)
    set_tests_properties(node.fs_inbox PROPERTIES LABELS node TIMEOUT 15)

    if(P2P)
        target_sources(sz_peer_request_test PRIVATE tests/peer_vouchers.cpp)
        target_compile_definitions(sz_peer_request_test PRIVATE SZ_PEER_TEST_FS)
        target_link_libraries(sz_peer_request_test PRIVATE liblmdb Threads::Threads)

        add_executable(sz_voucher_delivery_test tests/voucher_delivery.cpp)
        target_include_directories(sz_voucher_delivery_test PRIVATE p2p utils/include)
        target_compile_options(sz_voucher_delivery_test PRIVATE -UNDEBUG)
        target_link_libraries(sz_voucher_delivery_test PRIVATE node common liblmdb sodium Threads::Threads)
        add_test(NAME node.voucher_delivery COMMAND sz_voucher_delivery_test)
        set_tests_properties(node.voucher_delivery PROPERTIES LABELS node TIMEOUT 20)
    endif()
endif()

# TESTING
# option(NODE_BUILD_TESTS "Build node tests" ON)
# if(NODE_BUILD_TESTS)
#     enable_testing()
#     include(FetchContent)
#
#     FetchContent_Declare(
#       googletest
#       GIT_REPOSITORY https://github.com/google/googletest.git
#       GIT_TAG v1.14.0
#     )
#
#     FetchContent_MakeAvailable(googletest)
#
#     file(GLOB_RECURSE SOURCES CONFIGURE_DEPENDS "tests/*.cpp")
#
#     add_executable(p2p_tests ${SOURCES})
#
#     target_include_directories(p2p_tests
#         PRIVATE
#             ${CMAKE_SOURCE_DIR}/src
#     )
#
#     target_link_libraries(p2p_tests
#         PRIVATE p2p
#         PRIVATE GTest::gtest_main
#     )
#
#     include(GoogleTest)
#     gtest_discover_tests(p2p_tests)
# endif()

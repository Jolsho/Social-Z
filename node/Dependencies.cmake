include(FetchContent)
include(ExternalProject)

set(DEPS_SRC_DIR ${CMAKE_BINARY_DIR}/_deps)

set(FETCHCONTENT_UPDATES_DISCONNECTED ON)

##################################
## LMDB
##################################
ExternalProject_Add(lmdb_ep
    PREFIX ${DEPS_SRC_DIR}/lmdb
    GIT_REPOSITORY https://github.com/LMDB/lmdb.git
    GIT_TAG mdb.master3
    UPDATE_DISCONNECTED TRUE
    SOURCE_SUBDIR libraries/liblmdb
    BUILD_IN_SOURCE 1
    CONFIGURE_COMMAND ""
    BUILD_COMMAND make -j
    BUILD_BYPRODUCTS "${DEPS_SRC_DIR}/lmdb/src/lmdb_ep/libraries/liblmdb/liblmdb.a"
    INSTALL_COMMAND ""
)

set(LMDB_SRC ${DEPS_SRC_DIR}/lmdb/src/lmdb_ep/libraries/liblmdb)
file(MAKE_DIRECTORY ${LMDB_SRC})

add_library(liblmdb STATIC IMPORTED GLOBAL)
add_dependencies(liblmdb lmdb_ep)

set_target_properties(liblmdb PROPERTIES
    IMPORTED_LOCATION "${LMDB_SRC}/liblmdb.a"
    INTERFACE_INCLUDE_DIRECTORIES "${LMDB_SRC}"
)
install(
    FILES "${LMDB_SRC}/liblmdb.a"
    DESTINATION lib
)
install(FILES 
    ${LMDB_SRC}/lmdb.h 
    DESTINATION include/
)

##################################
## BLST
##################################
ExternalProject_Add(blst_ep
    PREFIX ${DEPS_SRC_DIR}/blst
    GIT_REPOSITORY https://github.com/supranational/blst.git
    GIT_TAG v0.3.15
    UPDATE_DISCONNECTED TRUE
    BUILD_IN_SOURCE 1
    CONFIGURE_COMMAND ""
    BUILD_COMMAND ./build.sh
    BUILD_BYPRODUCTS "${DEPS_SRC_DIR}/blst/src/blst_ep/libblst.a"
    INSTALL_COMMAND ""
)

set(BLST_SRC ${DEPS_SRC_DIR}/blst/src/blst_ep)

add_library(blst STATIC IMPORTED GLOBAL)
add_dependencies(blst blst_ep)

file(MAKE_DIRECTORY "${BLST_SRC}/bindings")

set_target_properties(blst PROPERTIES
    IMPORTED_LOCATION ${BLST_SRC}/libblst.a
    INTERFACE_INCLUDE_DIRECTORIES ${BLST_SRC}/bindings
)

install(
    FILES "${BLST_SRC}/libblst.a"
    DESTINATION lib
)
install(FILES 
    ${BLST_SRC}/bindings/blst.h 
    DESTINATION include/
)

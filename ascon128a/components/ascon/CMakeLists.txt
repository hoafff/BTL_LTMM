cmake_minimum_required(VERSION 3.16)

set(ASCON_C_DIR ${CMAKE_CURRENT_LIST_DIR}/../../third_party/ascon-c)

set(ASCON_ALG_DIR  ${ASCON_C_DIR}/crypto_aead/asconaead128)
set(ASCON_IMPL_DIR ${ASCON_ALG_DIR}/opt32)

file(GLOB ASCON_SRCS "${ASCON_IMPL_DIR}/*.c")

idf_component_register(
    SRCS ${ASCON_SRCS}
    INCLUDE_DIRS
        "include"           # components/ascon/include (crypto_aead.h)
        "${ASCON_ALG_DIR}"  # <-- có api.h ở đây
        "${ASCON_IMPL_DIR}" # <-- phòng trường hợp api.h nằm trong opt32
)

target_compile_definitions(${COMPONENT_LIB} PRIVATE
    ASCON_UNROLL_LOOPS=1
    ASCON_INLINE_PERM=1
)

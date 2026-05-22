cmake_minimum_required(VERSION 3.16)

# Thư mục repo ascon-c (đúng theo cây dự án của bạn)
set(ASCON_C_DIR ${CMAKE_CURRENT_LIST_DIR}/../../third_party/ascon-c)

# Thuật toán + implementation bạn đang dùng
set(ASCON_ALG_DIR  ${ASCON_C_DIR}/crypto_aead/asconaead128)
set(ASCON_IMPL_DIR ${ASCON_ALG_DIR}/opt32)

# CHỈ build các .c trong opt32 (ví dụ: aead.c, ... nếu có thêm file khác)
file(GLOB ASCON_SRCS "${ASCON_IMPL_DIR}/*.c")

idf_component_register(
    SRCS ${ASCON_SRCS}
    INCLUDE_DIRS
        "include"           # components/ascon/include (nơi bạn có crypto_aead.h)
        "${ASCON_IMPL_DIR}" # api.h, ascon.h, permutations.h, ...
        "${ASCON_ALG_DIR}"  # (phòng khi include cần level này)
)

# Option compile (đúng như bạn đang đặt)
target_compile_definitions(${COMPONENT_LIB} PRIVATE
    ASCON_UNROLL_LOOPS=1
    ASCON_INLINE_PERM=1
)

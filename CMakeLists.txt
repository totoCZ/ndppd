cmake_minimum_required(VERSION 3.14)
project(ndppd C)

include(CheckPIESupported)
check_pie_supported(OUTPUT_VARIABLE pie_error LANGUAGES C)
if(NOT CMAKE_C_LINK_PIE_SUPPORTED)
    message(WARNING "PIE is not supported at link time: ${pie_error}")
endif()

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

file(GLOB SRC CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.c")

add_executable(ndppd ${SRC})

target_compile_options(ndppd PRIVATE
        $<$<CONFIG:Debug>:-g -O0 -DDEBUG>
        $<$<NOT:$<CONFIG:Debug>>:-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2>
        -fstack-protector-strong
        -fno-strict-aliasing
        -Werror
        -Wall
        -Wextra
        -Wformat=2
        -Wno-format-nonliteral
        -Werror=format-security
        -Wshadow
        -Wno-missing-braces
        -Wno-missing-field-initializers
        -Wno-address-of-packed-member
)

if(NOT APPLE)
    target_link_options(ndppd PRIVATE -Wl,-z,relro,-z,now -Wl,-z,noexecstack)
endif()


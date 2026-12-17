# Builds a minimal application against an installed sslpkix, to check that the
# exported target carries everything a consumer needs (include paths and
# libcrypto). Configure with -DCMAKE_PREFIX_PATH=<sslpkix install prefix>.
cmake_minimum_required(VERSION 3.16)
project(sslpkix_consumer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(sslpkix REQUIRED)

add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE sslpkix::sslpkix)

cmake_minimum_required(VERSION 3.16)
project(clamp C)

add_library(clamp clamp.c)
add_executable(clamp_test clamp_test.c)
target_link_libraries(clamp_test clamp)
add_test(NAME clamp_low COMMAND clamp_test)

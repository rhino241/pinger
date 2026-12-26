cmake_minimum_required(VERSION 3.10)
project(cidr C)

if(NOT WIN32)
  message(FATAL_ERROR "cidr uses the Windows ICMP API and only builds on Windows")
endif()

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_executable(cidr cidr.c cidr.rc)
target_link_libraries(cidr PRIVATE iphlpapi ws2_32)

if(MINGW)
  target_link_options(cidr PRIVATE -static)
endif()

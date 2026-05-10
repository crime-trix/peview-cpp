cmake_minimum_required(VERSION 3.20)
project(peview-cpp VERSION 0.1.0 LANGUAGES CXX)

option(PEVIEW_BUILD_EXAMPLES "Build examples" ${PROJECT_IS_TOP_LEVEL})

add_library(peview-cpp INTERFACE)
add_library(peview::peview ALIAS peview-cpp)
target_compile_features(peview-cpp INTERFACE cxx_std_20)
target_include_directories(peview-cpp INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_definitions(peview-cpp INTERFACE WIN32_LEAN_AND_MEAN NOMINMAX)

if(PEVIEW_BUILD_EXAMPLES)
    add_executable(peview-dump examples/dump.cpp)
    target_link_libraries(peview-dump PRIVATE peview::peview)
endif()

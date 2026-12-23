cmake_minimum_required(VERSION 3.21)
project(MarshTelemetryParserTests LANGUAGES CXX)

add_executable(telemetry_parser_tests telemetry_parser_tests.cpp)
target_include_directories(telemetry_parser_tests PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")
target_compile_features(telemetry_parser_tests PRIVATE cxx_std_17)
if(MSVC)
  target_compile_options(telemetry_parser_tests PRIVATE /W4 /WX /permissive- /sdl /GS)
endif()

enable_testing()
add_test(NAME telemetry_parser_tests COMMAND telemetry_parser_tests)

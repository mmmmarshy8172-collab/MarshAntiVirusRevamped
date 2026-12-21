cmake_minimum_required(VERSION 3.21)
project(MarshProtectionService VERSION 0.5.10 LANGUAGES CXX RC)

if(NOT WIN32)
  message(FATAL_ERROR "Marsh native components are Windows-only.")
endif()
if(NOT MSVC)
  message(FATAL_ERROR "Use the Microsoft Visual C++ toolchain from Visual Studio Build Tools.")
endif()

function(configure_marsh_native target)
  target_compile_features(${target} PRIVATE cxx_std_17)
  target_compile_definitions(${target} PRIVATE UNICODE _UNICODE _WIN32_WINNT=0x0A00)
  target_compile_options(${target} PRIVATE /W4 /WX /permissive- /sdl /guard:cf /GS /EHsc)
  target_link_options(${target} PRIVATE /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF /CETCOMPAT)
  set_target_properties(${target} PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/bin"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_CURRENT_SOURCE_DIR}/bin"
    RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${CMAKE_CURRENT_SOURCE_DIR}/bin"
    RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${CMAKE_CURRENT_SOURCE_DIR}/bin"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_CURRENT_SOURCE_DIR}/bin"
    # Link the MSVC runtime statically so end-user PCs do not need a separate
    # Visual C++ Redistributable installation for these native components.
    MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endfunction()

add_executable(MarshProtectionService src/service.cpp src/service-version.rc)
configure_marsh_native(MarshProtectionService)
target_link_libraries(MarshProtectionService PRIVATE Advapi32 Crypt32 Wintrust)

add_executable(MarshProtectionClient src/client.cpp src/client-version.rc)
configure_marsh_native(MarshProtectionClient)
target_link_libraries(MarshProtectionClient PRIVATE Advapi32 Crypt32)

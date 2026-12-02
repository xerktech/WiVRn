# Patch for the bundled Boost, run with the Boost source dir as cwd: by FetchContent
# PATCH_COMMAND, and by the flatpak manifest (FULLY_DISCONNECTED skips PATCH_COMMAND).
# Boost.Locale <= 1.93 passes include/boost/locale.hpp to source_group(TREE include/boost/locale),
# which CMake 4.5 rejects ("is not a prefix of file"). Apply the upstream fix
# (boostorg/locale f51b58cd34, not yet in a release): drop locale.hpp from that list.
set(file libs/locale/CMakeLists.txt)
set(anchor [[list(FILTER sources_inc EXCLUDE REGEX "^src/")]])
set(fix [[list(REMOVE_ITEM sources_inc "${CMAKE_CURRENT_SOURCE_DIR}/include/boost/locale.hpp")]])

file(READ ${file} content)
string(FIND "${content}" "${fix}" already_patched)
if(already_patched EQUAL -1)
    string(FIND "${content}" "${anchor}" anchor_pos)
    if(anchor_pos EQUAL -1)
        message(FATAL_ERROR "PatchBoostLocale: anchor not found in ${file}; drop or update this patch")
    endif()
    string(REPLACE "${anchor}" "${anchor}\n${fix}" content "${content}")
    file(WRITE ${file} "${content}")
endif()

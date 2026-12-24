#pragma once

#include <filesystem>
#include <system_error>

namespace aegis::analysis::file {

enum class PathKind {
    file,
    directory,
    missing,
    other,
    error,
    unknown
};

PathKind classify_path(const std::filesystem::path& path,
                       std::error_code* out_ec = nullptr);

} // namespace aegis::analysis::file
#include "analysis/file/path_classifier.hpp"

namespace aegis::analysis::file {

PathKind classify_path(const std::filesystem::path& path, std::error_code* out_ec)
{
    std::error_code ec;
    const std::filesystem::file_status status = std::filesystem::status(path, ec);

    if (out_ec != nullptr) {
        *out_ec = ec;
    }

    if (ec) {
        return PathKind::error;
    }

    switch (status.type()) {
    case std::filesystem::file_type::not_found:
        return PathKind::missing;

    case std::filesystem::file_type::regular:
        return PathKind::file;

    case std::filesystem::file_type::directory:
        return PathKind::directory;

    case std::filesystem::file_type::none:
    case std::filesystem::file_type::unknown:
        return PathKind::unknown;

    default:
        return PathKind::other;
    }
}

} // namespace aegis::analysis::file
#pragma once

#include "detection/signatures/signature_database.hpp"

#include <cstdint>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace aegis::analysis::file {

struct ScannedFile {
    std::filesystem::path path;
    std::uintmax_t size_bytes{};
    std::string sha256;
    std::string signature_name;
    std::vector<std::string> yara_matches;
    double entropy{};
    int heuristic_score{};
    std::vector<std::string> heuristic_reasons;
};

struct ScanError {
    std::filesystem::path path;
    std::string message;
};

struct ScanSummary {
    std::vector<ScannedFile> files;
    std::vector<ScanError> errors;
    std::uintmax_t total_bytes{};
    std::size_t skipped_count{};
    bool time_limit_reached{};
    bool cancelled{};
};

using ScanProgress = std::function<void(std::size_t completed, std::size_t total)>;
using ScanCancellation = std::function<bool()>;

ScanSummary scan_path(const std::filesystem::path& root,
                      const detection::SignatureDatabase& signatures,
                      const std::filesystem::path& yara_executable = {},
                      const std::filesystem::path& yara_rules = {});

ScanSummary scan_paths(const std::vector<std::filesystem::path>& roots,
                       const detection::SignatureDatabase& signatures,
                       const std::filesystem::path& yara_executable = {},
                       const std::filesystem::path& yara_rules = {},
                       ScanProgress progress = {},
                       std::chrono::milliseconds time_limit = std::chrono::milliseconds::zero(),
                       ScanCancellation cancellation = {});

} // namespace aegis::analysis::file

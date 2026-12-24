#include "analysis/file/file_scanner.hpp"
#include "detection/signatures/signature_database.hpp"

#include <filesystem>
#include <iostream>
#include <string_view>

int main(int argc, char* argv[])
{
    if (argc != 3 || std::string_view(argv[1]) != "scan") {
        std::cerr << "Использование: aegis_cli scan <путь>\n";
        return 2;
    }

    aegis::detection::SignatureDatabase signatures;
    const auto database_path = std::filesystem::absolute(argv[0]).parent_path() /
        "signatures" / "sha256.txt";
    std::string database_error;
    if (!signatures.load(database_path, &database_error)) {
        std::cerr << database_error << '\n';
        return 1;
    }

    const auto executable_directory = std::filesystem::absolute(argv[0]).parent_path();
    const auto yara_executable = executable_directory / "engine" / "yara64.exe";
    const auto yara_rules = executable_directory / "engine" / "rules.yarc";
    const auto summary = aegis::analysis::file::scan_path(argv[2], signatures,
        yara_executable, yara_rules);
    std::size_t detections = 0;
    for (const auto& file : summary.files) {
        const bool detected = !file.signature_name.empty() || !file.yara_matches.empty() ||
            file.heuristic_score >= 40;
        if (detected) ++detections;
        std::cout << file.path.string() << " | " << file.size_bytes
                  << " bytes | SHA-256: " << file.sha256;
        if (file.heuristic_score >= 40 || !file.yara_matches.empty()) {
            std::cout << " | РИСК: " << file.heuristic_score;
        }
        if (!file.signature_name.empty()) {
            std::cout << " | DETECTED: " << file.signature_name;
        }
        for (const auto& match : file.yara_matches) {
            std::cout << " | YARA: " << match;
        }
        for (const auto& reason : file.heuristic_reasons) {
            std::cout << " | признак: " << reason;
        }
        std::cout << '\n';
    }

    for (const auto& error : summary.errors) {
        std::cerr << error.path.string() << ": " << error.message << '\n';
    }

    std::cout << "Files read: " << summary.files.size()
              << "; bytes read: " << summary.total_bytes
              << "; matches: ";
    std::cout << detections << "; errors: " << summary.errors.size() << '\n';
    return summary.errors.empty() ? 0 : 1;
}

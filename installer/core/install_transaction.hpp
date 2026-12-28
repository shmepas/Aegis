#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace aegis::installer {

struct InstallFile {
    std::string relative_path;
    std::string sha256;
};

bool read_manifest(const std::filesystem::path& path,
                   std::vector<InstallFile>& files,
                   std::string& error);
bool install_files(const std::filesystem::path& source_root,
                   const std::filesystem::path& install_root,
                   const std::vector<InstallFile>& files,
                   std::string& error);
bool uninstall_files(const std::filesystem::path& install_root,
                     std::string& error);

} // namespace aegis::installer

#pragma once

#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>

namespace aegis::detection {

class SignatureDatabase {
public:
    bool load(const std::filesystem::path& path, std::string* error = nullptr);
    const std::string* find(std::string_view sha256) const noexcept;
    std::size_t size() const noexcept;

private:
    std::unordered_map<std::string, std::string> signatures_;
};

} // namespace aegis::detection
#include "detection/signatures/signature_database.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace aegis::detection {
namespace {

std::string trim(std::string value)
{
    const auto first = std::find_if_not(value.begin(), value.end(),
        [](unsigned char ch) { return std::isspace(ch) != 0; });
    const auto last = std::find_if_not(value.rbegin(), value.rend(),
        [](unsigned char ch) { return std::isspace(ch) != 0; }).base();
    if (first >= last) {
        return {};
    }
    return std::string(first, last);
}

bool valid_sha256(std::string_view value)
{
    if (value.size() != 64) {
        return false;
    }
    return std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return std::isxdigit(ch) != 0;
    });
}

} // namespace

bool SignatureDatabase::load(const std::filesystem::path& path, std::string* error)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        if (error != nullptr) {
            *error = "Не удалось открыть файл сигнатур.";
        }
        return false;
    }

    std::unordered_map<std::string, std::string> loaded;
    std::string line;
    std::size_t line_number = 0;

    while (std::getline(input, line)) {
        ++line_number;
        line = trim(std::move(line));
        if (line.empty() || line.front() == '#') {
            continue;
        }

        const auto pipe_separator = line.find('|');
        const auto whitespace_separator = line.find_first_of(" \t");
        const auto separator = pipe_separator != std::string::npos
            ? pipe_separator
            : whitespace_separator;
        if (separator == std::string::npos) {
            if (error != nullptr) {
                *error = "Неверная запись в файле сигнатур, строка " +
                    std::to_string(line_number) + ".";
            }
            return false;
        }

        std::string hash = trim(line.substr(0, separator));
        std::string name = trim(line.substr(separator + 1));
        if (!valid_sha256(hash) || name.empty()) {
            if (error != nullptr) {
                *error = "Неверный SHA-256 или пустое имя, строка " +
                    std::to_string(line_number) + ".";
            }
            return false;
        }

        std::transform(hash.begin(), hash.end(), hash.begin(),
            [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        loaded.insert_or_assign(std::move(hash), std::move(name));
    }

    if (input.bad()) {
        if (error != nullptr) {
            *error = "Ошибка чтения файла сигнатур.";
        }
        return false;
    }

    signatures_ = std::move(loaded);
    if (error != nullptr) {
        error->clear();
    }
    return true;
}

const std::string* SignatureDatabase::find(std::string_view sha256) const noexcept
{
    const auto found = signatures_.find(std::string(sha256));
    return found == signatures_.end() ? nullptr : &found->second;
}

std::size_t SignatureDatabase::size() const noexcept
{
    return signatures_.size();
}

} // namespace aegis::detection

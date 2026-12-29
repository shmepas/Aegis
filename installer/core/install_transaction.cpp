#include "installer/core/install_transaction.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <random>
#include <set>
#include <sstream>
#include <system_error>
#include <vector>

namespace aegis::installer {
    namespace {

        constexpr char manifest_name[] = "aegis-install.manifest";

        bool safe_relative_path(const std::string& value)
        {
            if (value.empty() || value.find('\0') != std::string::npos || value.find('\\') != std::string::npos) return false;
            const std::filesystem::path path = std::filesystem::u8path(value);
            if (path.empty() || path.is_absolute() || path.has_root_name() || path.has_root_directory()) return false;
            for (const auto& part : path) if (part == ".." || part == ".") return false;
            return path.generic_string() == value;
        }

        bool sha256_file(const std::filesystem::path& path, std::string& hash, std::string& error)
        {
            HCRYPTPROV provider{};
            HCRYPTHASH hasher{};
            if (!CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
                error = "Не удалось создать криптографический контекст Windows.";
                return false;
            }
            if (!CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hasher)) {
                CryptReleaseContext(provider, 0);
                error = "Не удалось создать SHA-256.";
                return false;
            }
            std::ifstream input(path, std::ios::binary);
            if (!input) {
                CryptDestroyHash(hasher);
                CryptReleaseContext(provider, 0);
                error = "Не удалось открыть файл для проверки хеша.";
                return false;
            }
            std::vector<char> buffer(1024 * 1024);
            while (input) {
                input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
                const auto count = static_cast<DWORD>(input.gcount());
                if (count != 0 && !CryptHashData(hasher, reinterpret_cast<const BYTE*>(buffer.data()), count, 0)) {
                    CryptDestroyHash(hasher);
                    CryptReleaseContext(provider, 0);
                    error = "Ошибка расчёта SHA-256.";
                    return false;
                }
            }
            if (!input.eof()) {
                CryptDestroyHash(hasher);
                CryptReleaseContext(provider, 0);
                error = "Ошибка чтения файла при расчёте SHA-256.";
                return false;
            }
            std::array<BYTE, 32> digest{};
            DWORD digest_size = static_cast<DWORD>(digest.size());
            const bool success = CryptGetHashParam(hasher, HP_HASHVAL, digest.data(), &digest_size, 0) != FALSE;
            CryptDestroyHash(hasher);
            CryptReleaseContext(provider, 0);
            if (!success || digest_size != digest.size()) {
                error = "Windows не вернула полный SHA-256.";
                return false;
            }
            std::ostringstream text;
            text << std::hex << std::setfill('0');
            for (const BYTE byte : digest) text << std::setw(2) << static_cast<unsigned>(byte);
            hash = text.str();
            return true;
        }

        bool file_is_regular_and_not_reparse(const std::filesystem::path& path)
        {
            std::error_code ec;
            const auto status = std::filesystem::symlink_status(path, ec);
            if (ec || !std::filesystem::is_regular_file(status)) return false;
            const DWORD attributes = GetFileAttributesW(path.c_str());
            return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
        }

        bool path_has_no_reparse_components(const std::filesystem::path& root,
            const std::filesystem::path& relative)
        {
            std::filesystem::path current = root;
            DWORD attributes = GetFileAttributesW(current.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
            for (const auto& part : relative) {
                current /= part;
                attributes = GetFileAttributesW(current.c_str());
                if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
            }
            return true;
        }

        void remove_created_files(const std::filesystem::path& root, const std::vector<InstallFile>& files)
        {
            std::error_code ec;
            for (auto it = files.rbegin(); it != files.rend(); ++it) {
                if (!safe_relative_path(it->relative_path)) continue;
                const auto path = root / std::filesystem::u8path(it->relative_path);
                if (file_is_regular_and_not_reparse(path)) std::filesystem::remove(path, ec);
                ec.clear();
            }
            std::filesystem::remove(root / manifest_name, ec);
            ec.clear();
            std::vector<std::filesystem::path> directories;
            for (const auto& file : files) {
                auto parent = (root / std::filesystem::u8path(file.relative_path)).parent_path();
                while (parent != root && parent.lexically_normal().string().starts_with(root.lexically_normal().string())) {
                    directories.push_back(parent);
                    parent = parent.parent_path();
                }
            }
            std::sort(directories.begin(), directories.end(), [](const auto& a, const auto& b) { return a.native().size() > b.native().size(); });
            directories.erase(std::unique(directories.begin(), directories.end()), directories.end());
            for (const auto& directory : directories) {
                std::filesystem::remove(directory, ec);
                ec.clear();
            }
            std::filesystem::remove(root, ec);
        }

        bool write_install_manifest(const std::filesystem::path& root,
            const std::vector<InstallFile>& files,
            std::string& error)
        {
            std::ofstream output(root / manifest_name, std::ios::binary | std::ios::trunc);
            if (!output) {
                error = "Не удалось записать список установленных файлов.";
                return false;
            }
            output << "AEGIS_INSTALL_MANIFEST_1\n";
            for (const auto& file : files) output << file.sha256 << '\t' << file.relative_path << '\n';
            if (!output) {
                error = "Не удалось полностью записать список установленных файлов.";
                return false;
            }
            return true;
        }

    } // namespace

    bool read_manifest(const std::filesystem::path& path,
        std::vector<InstallFile>& files,
        std::string& error)
    {
        std::ifstream input(path, std::ios::binary);
        std::string line;
        const auto read_line = [&input, &line]() {
            if (!std::getline(input, line)) return false;
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return true;
            };
        if (!input || !read_line() ||
            (line != "AEGIS_PACKAGE_MANIFEST_1" && line != "AEGIS_INSTALL_MANIFEST_1")) {
            error = "Файл манифеста отсутствует или имеет неизвестный формат.";
            return false;
        }
        std::vector<InstallFile> parsed;
        std::set<std::string> seen;
        while (read_line()) {
            const auto separator = line.find('\t');
            if (separator != 64 || line.size() <= separator + 1) {
                error = "Строка манифеста повреждена.";
                return false;
            }
            InstallFile file{ line.substr(separator + 1), line.substr(0, separator) };
            if (!safe_relative_path(file.relative_path) ||
                !std::all_of(file.sha256.begin(), file.sha256.end(), [](unsigned char ch) { return std::isxdigit(ch) != 0; })) {
                error = "В манифесте найден небезопасный путь или хеш.";
                return false;
            }
            std::string folded = file.relative_path;
            std::transform(folded.begin(), folded.end(), folded.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
            if (!seen.insert(folded).second) { error = "В манифесте повторяется путь файла."; return false; }
            parsed.push_back(std::move(file));
        }
        if (!input.eof() || parsed.empty()) {
            error = "Манифест не прочитан полностью или не содержит файлов.";
            return false;
        }
        files = std::move(parsed);
        return true;
    }

    bool install_files(const std::filesystem::path& source_root,
        const std::filesystem::path& install_root,
        const std::vector<InstallFile>& files,
        std::string& error)
    {
        if (files.empty()) { error = "Список установки пуст."; return false; }
        std::error_code ec;
        const auto source = std::filesystem::canonical(source_root, ec);
        if (ec || !std::filesystem::is_directory(source)) { error = "Каталог пакета недоступен."; return false; }
        const DWORD existing_target = GetFileAttributesW(install_root.c_str());
        if (existing_target != INVALID_FILE_ATTRIBUTES) { error = "Каталог назначения уже существует; поверх него установка запрещена."; return false; }
        const DWORD target_error = GetLastError();
        if (target_error != ERROR_FILE_NOT_FOUND && target_error != ERROR_PATH_NOT_FOUND) { error = "Не удалось безопасно проверить каталог назначения."; return false; }
        auto parent = install_root.parent_path();
        std::vector<std::filesystem::path> missing_parents;
        while (!std::filesystem::exists(parent, ec) && !ec) { missing_parents.push_back(parent); parent = parent.parent_path(); }
        if (ec || parent.empty()) { error = "Не удалось проверить родительский каталог установки."; return false; }
        DWORD parent_attributes = GetFileAttributesW(parent.c_str());
        if (parent_attributes == INVALID_FILE_ATTRIBUTES || (parent_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            error = "Родительский каталог установки недоступен или является ссылкой.";
            return false;
        }
        for (auto it = missing_parents.rbegin(); it != missing_parents.rend(); ++it) {
            if (!std::filesystem::create_directory(*it, ec) || ec) { error = "Не удалось создать родительский каталог установки."; return false; }
            parent_attributes = GetFileAttributesW(it->c_str());
            if (parent_attributes == INVALID_FILE_ATTRIBUTES || (parent_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                error = "Родительский каталог установки заменён ссылкой.";
                return false;
            }
        }

        std::vector<InstallFile> checked;
        for (const auto& file : files) {
            if (!safe_relative_path(file.relative_path)) { error = "В списке установки указан небезопасный путь."; return false; }
            const auto source_path = source / std::filesystem::u8path(file.relative_path);
            if (!path_has_no_reparse_components(source, std::filesystem::u8path(file.relative_path)) ||
                !file_is_regular_and_not_reparse(source_path)) {
                error = "Файл пакета отсутствует, является ссылкой или не является обычным файлом: " + file.relative_path; return false;
            }
            std::string actual;
            if (!sha256_file(source_path, actual, error)) return false;
            if (actual != file.sha256) { error = "SHA-256 не совпал до копирования: " + file.relative_path; return false; }
            checked.push_back(file);
        }

        std::random_device random;
        const auto staging = install_root.parent_path() /
            (L".aegis-stage-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(random()));
        if (!std::filesystem::create_directory(staging, ec) || ec) { error = "Не удалось создать временный каталог установки."; return false; }
        bool success = true;
        for (const auto& file : checked) {
            const auto source_path = source / std::filesystem::u8path(file.relative_path);
            const auto target_path = staging / std::filesystem::u8path(file.relative_path);
            std::filesystem::create_directories(target_path.parent_path(), ec);
            if (ec || !std::filesystem::copy_file(source_path, target_path, std::filesystem::copy_options::none, ec) || ec) {
                error = "Не удалось скопировать файл: " + file.relative_path;
                success = false;
                break;
            }
            std::string copied_hash;
            if (!sha256_file(target_path, copied_hash, error) || copied_hash != file.sha256) {
                if (error.empty()) error = "SHA-256 не совпал после копирования: " + file.relative_path;
                else error += " (" + file.relative_path + ")";
                success = false;
                break;
            }
        }
        if (success) success = write_install_manifest(staging, checked, error);
        if (success) {
            std::filesystem::rename(staging, install_root, ec);
            if (ec) { error = "Не удалось завершить установку: " + ec.message(); success = false; }
        }
        if (!success) remove_created_files(staging, checked);
        return success;
    }

    bool uninstall_files(const std::filesystem::path& install_root, std::string& error)
    {
        const DWORD attributes = GetFileAttributesW(install_root.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            error = "Каталог установки отсутствует или является ссылкой.";
            return false;
        }
        std::vector<InstallFile> files;
        if (!read_manifest(install_root / manifest_name, files, error)) return false;

        const auto canonical_root = std::filesystem::canonical(install_root);
        for (const auto& file : files) {
            const auto path = install_root / std::filesystem::u8path(file.relative_path);
            const auto relative = std::filesystem::u8path(file.relative_path);
            const DWORD file_attrs = GetFileAttributesW(path.c_str());
            if (file_attrs == INVALID_FILE_ATTRIBUTES) {
                continue;
            }
            if (!path_has_no_reparse_components(install_root, relative) || !file_is_regular_and_not_reparse(path)) {
                error = "Файл из списка изменён на ссылку или имеет неверный тип: " + file.relative_path;
                return false;
            }
            const auto parent = std::filesystem::canonical(path.parent_path());
            const auto relative_parent = std::filesystem::relative(parent, canonical_root);
            if (relative_parent.is_absolute() || (!relative_parent.empty() && *relative_parent.begin() == "..")) {
                error = "Путь из списка выходит за пределы каталога Aegis.";
                return false;
            }
        }

        std::error_code ec;
        for (auto it = files.rbegin(); it != files.rend(); ++it) {
            const auto path = install_root / std::filesystem::u8path(it->relative_path);
            if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
                continue;
            }
            if (!std::filesystem::remove(path, ec) || ec) {
                error = "Не удалось удалить файл из списка: " + it->relative_path;
                return false;
            }
        }

        std::filesystem::remove(install_root / manifest_name, ec);
        if (ec) { error = "Не удалось удалить манифест установки."; return false; }

        std::vector<std::filesystem::path> directories;
        for (const auto& file : files) {
            auto current = (install_root / std::filesystem::u8path(file.relative_path)).parent_path();
            while (current != install_root) { directories.push_back(current); current = current.parent_path(); }
        }
        std::sort(directories.begin(), directories.end(), [](const auto& a, const auto& b) { return a.native().size() > b.native().size(); });
        directories.erase(std::unique(directories.begin(), directories.end()), directories.end());
        for (const auto& directory : directories) { std::filesystem::remove(directory, ec); ec.clear(); }
        std::filesystem::remove(install_root, ec);
        if (ec) error = "Программа удалена; каталог оставлен, потому что содержит файлы вне списка установки.";
        return true;
    }

} // namespace aegis::installer

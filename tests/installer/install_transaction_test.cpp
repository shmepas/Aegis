#include "installer/core/install_transaction.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

void require(bool condition, const char* message)
{
    if (!condition) {
        std::cerr << message << '\n';
        std::exit(1);
    }
}

void write_file(const std::filesystem::path& path, const std::string& data)
{
    std::filesystem::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary);
    out << data;
    require(static_cast<bool>(out), "не удалось создать временный файл теста");
}

} // namespace

int main()
{
    const auto temp = std::filesystem::temp_directory_path() /
        (L"aegis-installer-test-" + std::to_wstring(GetCurrentProcessId()));
    std::error_code ec;
    std::filesystem::remove_all(temp, ec);
    const auto payload = temp / L"payload";
    const auto target = temp / L"Programs" / L"Aegis";
    write_file(payload / L"Aegis.exe", "");
    write_file(payload / L"engine" / L"rules.yarc", "");
    const std::string empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    std::vector<aegis::installer::InstallFile> files{
        {"Aegis.exe", empty_hash}, {"engine/rules.yarc", empty_hash}
    };
    std::string error;
    require(aegis::installer::install_files(payload, target, files, error), "установка во временную папку не прошла");
    require(std::filesystem::is_regular_file(target / L"Aegis.exe"), "основной файл не установлен");
    require(std::filesystem::is_regular_file(target / L"engine" / L"rules.yarc"), "вложенный файл не установлен");
    write_file(target / L"user-created.txt", "оставить");
    const bool removed = aegis::installer::uninstall_files(target, error);
    require(removed, "удаление списка установки не прошло");
    require(std::filesystem::is_regular_file(target / L"user-created.txt"), "удаление затронуло файл вне манифеста");
    require(!std::filesystem::exists(target / L"Aegis.exe"), "файл из манифеста остался");

    const auto failed_target = temp / L"Programs" / L"Broken";
    files[0].sha256 = std::string(64, '0');
    require(!aegis::installer::install_files(payload, failed_target, files, error), "пакет с неверным хешем должен быть отклонён");
    require(!std::filesystem::exists(failed_target), "неуспешная установка оставила каталог назначения");

    std::filesystem::remove_all(temp, ec);
    return 0;
}

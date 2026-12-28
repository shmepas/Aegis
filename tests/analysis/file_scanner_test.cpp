#include "analysis/file/file_scanner.hpp"

#include <QCoreApplication>
#include <QFile>
#include <QTemporaryDir>

#include <filesystem>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {

std::filesystem::path fs_path(const QString& path)
{
#ifdef Q_OS_WIN
    return std::filesystem::path(path.toStdWString());
#else
    const QByteArray utf8 = path.toUtf8();
    return std::filesystem::path(std::string(utf8.constData(), static_cast<std::size_t>(utf8.size())));
#endif
}

bool write_file(const QString& path, const QByteArray& contents)
{
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        std::cerr << "Не удалось создать временный файл: " << file.errorString().toStdString() << '\n';
        return false;
    }
    if (file.write(contents) != contents.size()) {
        std::cerr << "Не удалось записать временный файл: " << file.errorString().toStdString() << '\n';
        return false;
    }
    return true;
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication application(argc, argv);
    QTemporaryDir temporary_directory;
    if (!temporary_directory.isValid()) {
        std::cerr << "Не удалось создать временный каталог для теста.\n";
        return 1;
    }

    const QString sample_path = temporary_directory.filePath("sample.txt");
    const QString signatures_path = temporary_directory.filePath("sha256.txt");
    if (!write_file(sample_path, "abc") ||
        !write_file(signatures_path,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad safe-test-signature\n")) {
        return 1;
    }

    aegis::detection::SignatureDatabase signatures;
    std::string load_error;
    if (!signatures.load(fs_path(signatures_path), &load_error)) {
        std::cerr << "Не удалось загрузить тестовую базу: " << load_error << '\n';
        return 1;
    }

    std::vector<std::pair<std::size_t, std::size_t>> progress_updates;
    const auto summary = aegis::analysis::file::scan_paths(
        {fs_path(sample_path)}, signatures, {}, {},
        [&progress_updates](std::size_t completed, std::size_t total) {
            progress_updates.emplace_back(completed, total);
        });

    if (!summary.errors.empty() || summary.files.size() != 1) {
        std::cerr << "Ожидался один проверенный файл без ошибок.\n";
        return 1;
    }
    const auto& file = summary.files.front();
    if (file.sha256 != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" ||
        file.signature_name != "safe-test-signature" || file.size_bytes != 3 || summary.total_bytes != 3) {
        std::cerr << "Сканер вернул неверный хеш, размер или совпадение сигнатуры.\n";
        return 1;
    }
    if (progress_updates.size() != 1 ||
        progress_updates.front() != std::pair<std::size_t, std::size_t>{1, 1}) {
        std::cerr << "Сканер передал неверные значения прогресса.\n";
        return 1;
    }

    const auto missing_summary = aegis::analysis::file::scan_paths(
        {fs_path(temporary_directory.filePath("missing"))}, signatures);
    if (missing_summary.skipped_count != 1 || missing_summary.errors.size() != 1 ||
        missing_summary.errors.front().message.empty()) {
        std::cerr << "Пропущенный путь должен учитываться и иметь причину.\n";
        return 1;
    }

    const auto cancelled_summary = aegis::analysis::file::scan_paths(
        {fs_path(sample_path)}, signatures, {}, {}, {}, std::chrono::milliseconds::zero(),
        [] { return true; });
    if (!cancelled_summary.cancelled || !cancelled_summary.files.empty()) {
        std::cerr << "Сканер должен остановиться по запросу отмены.\n";
        return 1;
    }

    std::cout << "Проверка контракта сканера пройдена.\n";
    return 0;
}

#include "analysis/file/file_scanner.hpp"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QProcess>
#include <QSet>
#include <QString>
#include <QFileInfo>
#include <QDirIterator>

#include <array>
#include <algorithm>
#include <cmath>
#include <chrono>
#include <iterator>
#include <limits>
#include <system_error>

namespace aegis::analysis::file {
namespace {

QString path_text(const std::filesystem::path& path)
{
    return QString::fromStdU16String(path.u16string());
}

std::filesystem::path fs_path(const QString& path)
{
#ifdef Q_OS_WIN
    return std::filesystem::path(path.toStdWString());
#else
    const QByteArray utf8 = path.toUtf8();
    return std::filesystem::path(std::string(utf8.constData(), static_cast<std::size_t>(utf8.size())));
#endif
}
void add_error(ScanSummary& summary,
               const std::filesystem::path& path,
               const std::string& message)
{
    summary.errors.push_back(ScanError{path, message});
}

void add_skipped(ScanSummary& summary,
                 const std::filesystem::path& path,
                 const std::string& message)
{
    ++summary.skipped_count;
    add_error(summary, path, message);
}

void add_indicator(ScannedFile& file, const QByteArray& sample,
                   const QByteArray& first, const QByteArray& second,
                   int score, const char* description)
{
    if (sample.contains(first) && (second.isEmpty() || sample.contains(second))) {
        file.heuristic_score += score;
        file.heuristic_reasons.emplace_back(description);
    }
}

void calculate_heuristics(ScannedFile& file, const std::array<std::uint64_t, 256>& counts,
                          std::uintmax_t total, const QByteArray& sample)
{
    if (total != 0) {
        double entropy = 0.0;
        for (const std::uint64_t count : counts) {
            if (count == 0) continue;
            const double probability = static_cast<double>(count) / static_cast<double>(total);
            entropy -= probability * std::log2(probability);
        }
        file.entropy = entropy;
    }

    QByteArray text = sample.toLower();
    QByteArray utf16_text;
    utf16_text.reserve(sample.size() / 2);
    for (qsizetype i = 0; i + 1 < sample.size(); i += 2) {
        if (sample[i] == '\0') utf16_text.append(static_cast<char>(std::tolower(static_cast<unsigned char>(sample[i + 1]))));
        else if (sample[i + 1] == '\0') utf16_text.append(static_cast<char>(std::tolower(static_cast<unsigned char>(sample[i]))));
    }
    text += utf16_text;
    add_indicator(file, text, "powershell", "-enc", 22, "PowerShell с закодированной командой");
    add_indicator(file, text, "powershell", "-encodedcommand", 22, "PowerShell с закодированной командой");
    add_indicator(file, text, "frombase64string", {}, 12, "Декодирование встроенного Base64");
    add_indicator(file, text, "downloadstring", {}, 18, "Загрузка данных скриптом");
    add_indicator(file, text, "urldownloadtofile", {}, 18, "Загрузка файла через WinINet");
    add_indicator(file, text, "invoke-webrequest", {}, 12, "Загрузка данных командлетом PowerShell");

    int injection = 0;
    injection += text.contains("virtualallocex") ? 1 : 0;
    injection += text.contains("writeprocessmemory") ? 1 : 0;
    injection += text.contains("createremotethread") ? 1 : 0;
    if (injection >= 2) {
        file.heuristic_score += 24;
        file.heuristic_reasons.emplace_back("Набор API для внедрения кода в процесс");
    }

    if ((text.contains("vssadmin") && text.contains("delete shadows")) ||
        (text.contains("wbadmin") && text.contains("delete catalog")) ||
        (text.contains("cryptencrypt") && text.contains("findfirstfile"))) {
        file.heuristic_score += 30;
        file.heuristic_reasons.emplace_back("Признаки удаления резервных копий или массовой обработки файлов");
    }

    if (total >= 32768 && file.entropy >= 7.35) {
        file.heuristic_score += 16;
        file.heuristic_reasons.emplace_back("Высокая энтропия содержимого");
    }

    if (text.contains("currentversion\\run") || text.contains("\\runonce")) {
        file.heuristic_score += 10;
        file.heuristic_reasons.emplace_back("Строка, связанная с автозапуском Windows");
    }
    file.heuristic_score = std::min(file.heuristic_score, 100);
}

bool scan_file(const std::filesystem::path& path,
               const detection::SignatureDatabase& signatures,
               ScanSummary& summary,
               const std::chrono::steady_clock::time_point* deadline)
{
    QFile input(path_text(path));
    if (!input.open(QIODevice::ReadOnly)) {
        add_skipped(summary, path, input.errorString().toStdString());
        return true;
    }

    QCryptographicHash hasher(QCryptographicHash::Sha256);
    std::uintmax_t bytes_read = 0;
    std::array<std::uint64_t, 256> byte_counts{};
    QByteArray sample;
    constexpr qsizetype sample_limit = 2 * 1024 * 1024;
    while (!input.atEnd()) {
        if (deadline != nullptr && std::chrono::steady_clock::now() >= *deadline) return false;
        const QByteArray block = input.read(1024 * 1024);
        if (block.isEmpty() && input.error() != QFileDevice::NoError) {
            add_skipped(summary, path, input.errorString().toStdString());
            return true;
        }
        hasher.addData(block);
        bytes_read += static_cast<std::uintmax_t>(block.size());
        for (const unsigned char byte : block) ++byte_counts[byte];
        if (sample.size() < sample_limit) {
            sample.append(block.constData(), std::min(block.size(), sample_limit - sample.size()));
        }
    }

    if (input.error() != QFileDevice::NoError) {
        add_skipped(summary, path, input.errorString().toStdString());
        return true;
    }

    const std::string hash = hasher.result().toHex().toStdString();
    const std::string* signature = signatures.find(hash);
    ScannedFile scanned;
    scanned.path = path;
    scanned.size_bytes = bytes_read;
    scanned.sha256 = hash;
    if (signature != nullptr) scanned.signature_name = *signature;
    calculate_heuristics(scanned, byte_counts, bytes_read, sample);
    summary.files.push_back(std::move(scanned));
    summary.total_bytes += bytes_read;
    return true;
}

void scan_yara(ScanSummary& summary,
               const std::filesystem::path& executable,
               const std::filesystem::path& rules,
               const std::filesystem::path& root,
               const std::chrono::steady_clock::time_point* deadline)
{
    if (summary.files.empty() || executable.empty() || rules.empty()) {
        return;
    }

    QProcess process;
    process.setProgram(path_text(executable));
    QStringList arguments{"-C", "-w"};
    if (std::filesystem::is_directory(root)) arguments.push_back("-r");
    arguments.push_back(path_text(rules));
    arguments.push_back(path_text(root));
    process.setArguments(arguments);
    process.start();
    if (!process.waitForStarted(5000)) {
        add_error(summary, {}, "YARA не запустился или завершился с ошибкой: " +
            process.errorString().toStdString());
        process.kill();
        process.waitForFinished();
        return;
    }
    int wait_ms = -1;
    if (deadline != nullptr) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            *deadline - std::chrono::steady_clock::now()).count();
        wait_ms = static_cast<int>(std::clamp<std::int64_t>(remaining, 0, std::numeric_limits<int>::max()));
    }
    if (!process.waitForFinished(wait_ms)) {
        process.kill();
        process.waitForFinished();
        if (deadline != nullptr) summary.time_limit_reached = true;
        return;
    }

    const QByteArray output = process.readAllStandardOutput();
    for (const QByteArray& line : output.split('\n')) {
        const int separator = line.indexOf(' ');
        if (separator <= 0) {
            continue;
        }
        const std::string rule_name = line.left(separator).toStdString();
        const QString matched_path = QString::fromLocal8Bit(line.mid(separator + 1)).trimmed();
        for (ScannedFile& file : summary.files) {
            if (QDir::cleanPath(path_text(file.path)).compare(QDir::cleanPath(matched_path), Qt::CaseInsensitive) == 0) {
                file.yara_matches.push_back(rule_name);
                break;
            }
        }
    }

    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
        const std::string details = process.readAllStandardError().trimmed().toStdString();
        add_error(summary, root, details.empty()
            ? "YARA не смог завершить анализ файлов."
            : "Ошибка YARA: " + details);
    }
}

} // namespace

ScanSummary scan_path(const std::filesystem::path& root,
                      const detection::SignatureDatabase& signatures,
                      const std::filesystem::path& yara_executable,
                      const std::filesystem::path& yara_rules)
{
    return scan_paths({root}, signatures, yara_executable, yara_rules);
}

ScanSummary scan_paths(const std::vector<std::filesystem::path>& roots,
                       const detection::SignatureDatabase& signatures,
                       const std::filesystem::path& yara_executable,
                       const std::filesystem::path& yara_rules,
                       ScanProgress progress,
                       std::chrono::milliseconds time_limit)
{
    ScanSummary combined;
    QSet<QString> seen_paths;
    const bool has_deadline = time_limit > std::chrono::milliseconds::zero();
    const auto deadline_value = std::chrono::steady_clock::now() + time_limit;
    const auto* deadline = has_deadline ? &deadline_value : nullptr;
    std::vector<std::filesystem::path> files;
    for (const auto& root : roots) {
        if (deadline != nullptr && std::chrono::steady_clock::now() >= *deadline) {
            combined.time_limit_reached = true;
            break;
        }
        const QString root_text = path_text(root);
        const QFileInfo root_info(root_text);
        auto add_file = [&](const std::filesystem::path& path) {
            const QString key = QDir::cleanPath(path_text(path)).toCaseFolded();
            if (seen_paths.contains(key)) return;
            seen_paths.insert(key);
            files.push_back(path);
        };
        if (!root_info.exists()) {
            add_skipped(combined, root, "Путь не найден или недоступен.");
            continue;
        }
        if (root_info.isFile()) {
            add_file(root);
            continue;
        }
        if (!root_info.isDir()) {
            add_skipped(combined, root, "Путь не указывает на обычный файл или каталог.");
            continue;
        }

        std::vector<std::filesystem::path> directories{root};
        while (!directories.empty()) {
            if (deadline != nullptr && std::chrono::steady_clock::now() >= *deadline) {
                combined.time_limit_reached = true;
                break;
            }
            const auto directory = std::move(directories.back());
            directories.pop_back();
            std::error_code ec;
            std::filesystem::directory_iterator iterator(directory, ec);
            if (ec) {
                add_skipped(combined, directory, ec.message());
                continue;
            }
            const std::filesystem::directory_iterator end;
            while (iterator != end) {
                if (deadline != nullptr && std::chrono::steady_clock::now() >= *deadline) {
                    combined.time_limit_reached = true;
                    break;
                }
                const auto entry_path = iterator->path();
                const auto status = iterator->symlink_status(ec);
                if (ec) {
                    add_skipped(combined, entry_path, ec.message());
                    ec.clear();
                } else if (std::filesystem::is_regular_file(status)) {
                    add_file(entry_path);
                } else if (std::filesystem::is_directory(status)) {
                    directories.push_back(entry_path);
                }
                iterator.increment(ec);
                if (ec) {
                    add_skipped(combined, directory, ec.message());
                    break;
                }
            }
            if (combined.time_limit_reached) break;
        }
        if (combined.time_limit_reached) break;
    }

    if (progress) progress(0, files.size());
    std::size_t completed = 0;
    for (const auto& path : files) {
        if (deadline != nullptr && std::chrono::steady_clock::now() >= *deadline) {
            combined.time_limit_reached = true;
            break;
        }
        if (!scan_file(path, signatures, combined, deadline)) {
            combined.time_limit_reached = true;
            break;
        }
        ++completed;
        if (progress) progress(completed, files.size());
    }
    if (completed == files.size()) {
        for (const auto& root : roots) {
            if (deadline != nullptr && std::chrono::steady_clock::now() >= *deadline) {
                combined.time_limit_reached = true;
                break;
            }
            scan_yara(combined, yara_executable, yara_rules, root, deadline);
            if (combined.time_limit_reached) break;
        }
    }
    return combined;
}

} // namespace aegis::analysis::file

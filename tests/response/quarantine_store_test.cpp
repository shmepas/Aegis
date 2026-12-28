#include "response/quarantine/quarantine_store.hpp"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>

#include <iostream>

namespace {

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

QString hash_bytes(const QByteArray& contents)
{
    return QCryptographicHash::hash(contents, QCryptographicHash::Sha256).toHex();
}

bool test_quarantine_and_restore(const QString& root)
{
    const QString source = QDir(root).filePath("restore/sample.txt");
    const QString store_path = QDir(root).filePath("restore/quarantine");
    const QByteArray contents("safe quarantine fixture");
    if (!QDir().mkpath(QFileInfo(source).absolutePath()) || !write_file(source, contents)) return false;

    aegis::response::QuarantineStore store(store_path);
    aegis::response::QuarantineRecord record;
    QString error;
    if (!store.quarantine(source, hash_bytes(contents), &record, &error)) {
        std::cerr << "Не удалось поместить временный файл в карантин: " << error.toStdString() << '\n';
        return false;
    }
    if (QFileInfo::exists(source) || record.sha256 != hash_bytes(contents) ||
        !QFileInfo::exists(record.stored_path)) {
        std::cerr << "После помещения в карантин не совпали путь или SHA-256.\n";
        return false;
    }
    if (!store.restore(record.id, &error)) {
        std::cerr << "Не удалось восстановить временный файл: " << error.toStdString() << '\n';
        return false;
    }
    QFile restored(source);
    if (!restored.open(QIODevice::ReadOnly)) {
        std::cerr << "Восстановленный файл не совпал с исходным.\n";
        return false;
    }
    const QByteArray restored_contents = restored.readAll();
    if (restored_contents != contents || hash_bytes(restored_contents) != record.sha256) {
        std::cerr << "Восстановленный файл не совпал с исходным по содержимому или SHA-256.\n";
        return false;
    }
    return store.records(&error).isEmpty() && error.isEmpty();
}

bool test_corrupt_metadata(const QString& root)
{
    const QString store_path = QDir(root).filePath("corrupt/quarantine");
    if (!QDir().mkpath(store_path)) return false;
    const QString id = QStringLiteral("123e4567-e89b-12d3-a456-426614174000");
    if (!write_file(QDir(store_path).filePath(id + ".json"), "{broken")) return false;

    aegis::response::QuarantineStore store(store_path);
    QString error;
    if (!store.records(&error).isEmpty() || error.isEmpty()) {
        std::cerr << "Повреждённые метаданные не сообщили об ошибке.\n";
        return false;
    }
    if (store.restore(id, &error) || error.isEmpty()) {
        std::cerr << "Восстановление с повреждёнными метаданными не остановлено.\n";
        return false;
    }
    return true;
}

bool test_busy_destination(const QString& root)
{
    const QString source = QDir(root).filePath("busy/sample.txt");
    const QString store_path = QDir(root).filePath("busy/quarantine");
    const QByteArray contents("safe busy-path fixture");
    if (!QDir().mkpath(QFileInfo(source).absolutePath()) || !write_file(source, contents)) return false;

    aegis::response::QuarantineStore store(store_path);
    aegis::response::QuarantineRecord record;
    QString error;
    if (!store.quarantine(source, hash_bytes(contents), &record, &error)) return false;
    if (!write_file(source, "keep this existing file")) return false;
    if (store.restore(record.id, &error) || error.isEmpty() ||
        !QFileInfo::exists(record.stored_path)) {
        std::cerr << "Занятый исходный путь должен остановить восстановление и сохранить карантин.\n";
        return false;
    }
    return true;
}

bool test_missing_quarantined_file(const QString& root)
{
    const QString source = QDir(root).filePath("missing/sample.txt");
    const QString store_path = QDir(root).filePath("missing/quarantine");
    const QByteArray contents("safe missing-file fixture");
    if (!QDir().mkpath(QFileInfo(source).absolutePath()) || !write_file(source, contents)) return false;

    aegis::response::QuarantineStore store(store_path);
    aegis::response::QuarantineRecord record;
    QString error;
    if (!store.quarantine(source, hash_bytes(contents), &record, &error)) return false;
    if (!QFile::remove(record.stored_path)) return false;
    if (store.restore(record.id, &error) || error.isEmpty()) {
        std::cerr << "Отсутствующий файл карантина должен остановить восстановление.\n";
        return false;
    }
    return true;
}

} // namespace

int main()
{
    QTemporaryDir temporary_directory;
    if (!temporary_directory.isValid()) {
        std::cerr << "Не удалось создать временный каталог теста карантина.\n";
        return 1;
    }

    const QString root = temporary_directory.path();
    if (!test_quarantine_and_restore(root) || !test_corrupt_metadata(root) ||
        !test_busy_destination(root) || !test_missing_quarantined_file(root)) {
        return 1;
    }
    std::cout << "Проверки карантина пройдены.\n";
    return 0;
}

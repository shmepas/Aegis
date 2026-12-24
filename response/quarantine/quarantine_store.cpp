#include "response/quarantine/quarantine_store.hpp"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QDateTime>
#include <QUuid>

namespace aegis::response {
namespace {

QString hash_file(const QString& path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return {};
    QCryptographicHash hash(QCryptographicHash::Sha256);
    while (!file.atEnd()) {
        const QByteArray data = file.read(1024 * 1024);
        if (data.isEmpty() && file.error() != QFileDevice::NoError) return {};
        hash.addData(data);
    }
    return hash.result().toHex();
}

QJsonObject to_json(const QuarantineRecord& record)
{
    return {{"id", record.id}, {"original_path", record.original_path},
            {"stored_path", record.stored_path}, {"sha256", record.sha256},
            {"added_at", record.added_at}};
}

QuarantineRecord from_json(const QJsonObject& object)
{
    return {object.value("id").toString(), object.value("original_path").toString(),
            object.value("stored_path").toString(), object.value("sha256").toString(),
            object.value("added_at").toString()};
}

bool copy_verified(const QString& source, const QString& destination,
                   const QString& expected_hash, QString* error)
{
    if (!QFile::copy(source, destination)) {
        if (error) *error = "Не удалось скопировать файл.";
        return false;
    }
    if (hash_file(destination).compare(expected_hash, Qt::CaseInsensitive) != 0) {
        QFile::remove(destination);
        if (error) *error = "Контрольная сумма копии не совпала. Исходный файл сохранён.";
        return false;
    }
    return true;
}

} // namespace

QuarantineStore::QuarantineStore(QString directory) : directory_(std::move(directory))
{
}

QString QuarantineStore::directory() const { return directory_; }

QString QuarantineStore::metadata_path(const QString& id) const
{
    return QDir(directory_).filePath(id + ".json");
}

QString QuarantineStore::data_path(const QString& id) const
{
    return QDir(directory_).filePath(id + ".qtn");
}

QVector<QuarantineRecord> QuarantineStore::records(QString* error) const
{
    QVector<QuarantineRecord> result;
    QDir directory(directory_);
    if (!directory.exists()) {
        if (error) error->clear();
        return result;
    }
    const QFileInfoList files = directory.entryInfoList({"*.json"}, QDir::Files, QDir::Name);
    for (const QFileInfo& info : files) {
        QFile file(info.absoluteFilePath());
        if (!file.open(QIODevice::ReadOnly)) {
            if (error) *error = "Не удалось прочитать запись карантина: " + info.fileName();
            continue;
        }
        QJsonParseError parse_error;
        const QJsonDocument document = QJsonDocument::fromJson(file.readAll(), &parse_error);
        if (parse_error.error != QJsonParseError::NoError || !document.isObject()) {
            if (error) *error = "Повреждена запись карантина: " + info.fileName();
            continue;
        }
        result.push_back(from_json(document.object()));
    }
    if (error && error->isEmpty()) error->clear();
    return result;
}

bool QuarantineStore::quarantine(const QString& source, const QString& sha256,
                                 QuarantineRecord* record, QString* error)
{
    if (!QDir().mkpath(directory_)) {
        if (error) *error = "Не удалось создать каталог карантина.";
        return false;
    }
    QFileInfo info(source);
    if (!info.exists() || !info.isFile()) {
        if (error) *error = "Исходный файл не найден или не является обычным файлом.";
        return false;
    }

    const QString actual_hash = hash_file(source);
    if (actual_hash.isEmpty()) {
        if (error) *error = "Не удалось прочитать файл перед помещением в карантин.";
        return false;
    }
    if (!sha256.isEmpty() && actual_hash.compare(sha256, Qt::CaseInsensitive) != 0) {
        if (error) *error = "Файл изменился после проверки. Запусти сканирование ещё раз.";
        return false;
    }

    const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QString stored = data_path(id);
    if (!QFile::rename(source, stored)) {
        if (!copy_verified(source, stored, actual_hash, error)) return false;
        if (!QFile::remove(source)) {
            QFile::remove(stored);
            if (error) *error = "Копия создана, но исходный файл не удалось убрать. Файл оставлен на месте.";
            return false;
        }
    }

    QuarantineRecord item{id, info.absoluteFilePath(), stored, actual_hash,
                          QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)};
    QSaveFile metadata(metadata_path(id));
    const QByteArray metadata_bytes = QJsonDocument(to_json(item)).toJson();
    if (!metadata.open(QIODevice::WriteOnly) || metadata.write(metadata_bytes) != metadata_bytes.size() || !metadata.commit()) {
        if (!QFile::rename(stored, source)) {
            if (!QFile::copy(stored, source)) {
                if (error) *error = "Не удалось сохранить запись или вернуть исходный файл. Данные остались в каталоге карантина.";
                return false;
            }
            QFile::remove(stored);
        }
        if (error) *error = "Не удалось записать данные карантина.";
        return false;
    }

    if (record) *record = item;
    if (error) error->clear();
    return true;
}

bool QuarantineStore::remove(const QString& id, QString* error)
{
    const QUuid parsed_id(id);
    if (parsed_id.isNull()) {
        if (error) *error = "Идентификатор записи карантина некорректен.";
        return false;
    }

    const QString metadata_name = metadata_path(id);
    QFile metadata_file(metadata_name);
    if (!metadata_file.open(QIODevice::ReadOnly)) {
        if (error) *error = "Запись карантина не найдена или недоступна.";
        return false;
    }
    const QByteArray metadata_bytes = metadata_file.readAll();
    const QJsonDocument document = QJsonDocument::fromJson(metadata_bytes);
    if (!document.isObject()) {
        if (error) *error = "Запись карантина повреждена.";
        return false;
    }
    const QuarantineRecord item = from_json(document.object());
    if (item.id != id) {
        if (error) *error = "Идентификатор записи не совпадает.";
        return false;
    }
    metadata_file.close();

    if (!QFile::remove(metadata_name)) {
        if (error) *error = "Не удалось удалить запись карантина.";
        return false;
    }

    const QString stored = data_path(id);
    if (QFileInfo::exists(stored) && !QFile::remove(stored)) {
        QSaveFile rollback(metadata_name);
        const bool restored = rollback.open(QIODevice::WriteOnly) &&
            rollback.write(metadata_bytes) == metadata_bytes.size() && rollback.commit();
        if (error) {
            *error = restored
                ? "Не удалось удалить файл из карантина. Запись восстановлена."
                : "Не удалось удалить файл из карантина или восстановить запись. Проверь каталог карантина вручную.";
        }
        return false;
    }

    if (error) error->clear();
    return true;
}

bool QuarantineStore::restore(const QString& id, QString* error)
{
    QFile metadata_file(metadata_path(id));
    if (!metadata_file.open(QIODevice::ReadOnly)) {
        if (error) *error = "Запись карантина не найдена.";
        return false;
    }
    const QJsonDocument document = QJsonDocument::fromJson(metadata_file.readAll());
    metadata_file.close();
    if (!document.isObject()) {
        if (error) *error = "Запись карантина повреждена.";
        return false;
    }
    const QuarantineRecord item = from_json(document.object());
    if (QFileInfo::exists(item.original_path)) {
        if (error) *error = "Исходный путь уже занят. Переименуй или перемести существующий файл перед восстановлением.";
        return false;
    }
    if (!QFileInfo::exists(item.stored_path)) {
        if (error) *error = "Файл карантина отсутствует.";
        return false;
    }
    if (hash_file(item.stored_path).compare(item.sha256, Qt::CaseInsensitive) != 0) {
        if (error) *error = "Контрольная сумма файла карантина не совпала. Восстановление остановлено.";
        return false;
    }

    if (!QFile::rename(item.stored_path, item.original_path)) {
        if (!copy_verified(item.stored_path, item.original_path, item.sha256, error)) return false;
        if (!QFile::remove(item.stored_path)) {
            QFile::remove(item.original_path);
            if (error) *error = "Не удалось удалить копию из карантина; восстановление отменено.";
            return false;
        }
    }
    if (!QFile::remove(metadata_path(id))) {
        if (error) *error = "Файл восстановлен, но запись карантина не удалось удалить.";
        return false;
    }
    if (error) error->clear();
    return true;
}

} // namespace aegis::response

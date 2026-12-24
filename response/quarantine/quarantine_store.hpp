#pragma once

#include <QString>
#include <QVector>

namespace aegis::response {

struct QuarantineRecord {
    QString id;
    QString original_path;
    QString stored_path;
    QString sha256;
    QString added_at;
};

class QuarantineStore {
public:
    explicit QuarantineStore(QString directory);

    QString directory() const;
    QVector<QuarantineRecord> records(QString* error = nullptr) const;
    bool quarantine(const QString& source, const QString& sha256,
                    QuarantineRecord* record = nullptr, QString* error = nullptr);
    bool restore(const QString& id, QString* error = nullptr);
    bool remove(const QString& id, QString* error = nullptr);

private:
    QString metadata_path(const QString& id) const;
    QString data_path(const QString& id) const;
    QString directory_;
};

} // namespace aegis::response

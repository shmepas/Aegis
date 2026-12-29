#pragma once

#include <QString>
#include <QStringList>
#include <QVector>

#include <cstdint>

namespace aegis::monitoring::windows {

struct ProcessRecord {
    std::uint32_t pid{};
    std::uint32_t parent_pid{};
    std::uint64_t creation_time{};
    QString name;
    QString path;
    QString path_error;
    QString sha256;
    QString severity{QStringLiteral("нет данных")};
    QStringList reasons;
    QStringList connections;
    QString connections_error;
};

struct ProcessSnapshot {
    QVector<ProcessRecord> processes;
    QString error;
};

ProcessSnapshot collect_process_snapshot();

} // namespace aegis::monitoring::windows

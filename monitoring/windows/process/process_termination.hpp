#pragma once

#include <QString>

#include <cstdint>

namespace aegis::monitoring::windows {

struct TerminationResult {
    bool terminated{};
    QString error;
};

TerminationResult terminate_process(std::uint32_t pid, std::uint64_t expected_creation_time);

} // namespace aegis::monitoring::windows

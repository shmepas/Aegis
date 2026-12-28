#pragma once

#include <QFileSystemWatcher>
#include <QLabel>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QTableWidget>
#include <QTextEdit>
#include <QWidget>
#include <QGraphicsView>
#include <QLineEdit>
#include <QComboBox>

#include <functional>

#include "monitoring/windows/process/process_snapshot.hpp"

namespace aegis::gui::pages {

struct OverviewWidgets {
    QLabel* hero_title{};
    QLabel* hero_text{};
    QWidget* files_card{};
    QWidget* threats_card{};
    QWidget* base_card{};
    QTableWidget* results{};
};

struct ScanWidgets {
    QProgressBar* progress{};
    QPushButton* cancel{};
    QLabel* summary{};
    QTableWidget* results{};
};

struct ProcessWidgets {
    QPushButton* refresh{};
    std::function<void(aegis::monitoring::windows::ProcessSnapshot)> display_snapshot;
};

struct QuarantineWidgets {
    QTableWidget* table{};
};

struct IntelWidgets {
    QTextEdit* text{};
};

struct MonitorWidgets {
    QLabel* status{};
    QLabel* results{};
    QTableWidget* events{};
    QFileSystemWatcher* watcher{};
};

QWidget* create_overview_page(QWidget* parent, OverviewWidgets& widgets,
                              std::function<void()> quick_scan,
                              std::function<void()> full_scan,
                              std::function<void()> choose_scan);
QWidget* create_scan_page(QWidget* parent, ScanWidgets& widgets,
                          std::function<void()> choose_scan,
                          std::function<void()> quick_scan,
                          std::function<void()> full_scan,
                          std::function<void()> cancel_scan,
                          std::function<void()> quarantine_selected);
QWidget* create_process_page(QWidget* parent, ProcessWidgets& widgets,
                             std::function<void()> refresh_processes);
QWidget* create_quarantine_page(QWidget* parent, QuarantineWidgets& widgets,
                                std::function<void()> add_file,
                                std::function<void()> restore,
                                std::function<void()> remove);
QWidget* create_intel_page(QWidget* parent, IntelWidgets& widgets);
QWidget* create_monitor_page(QWidget* parent, MonitorWidgets& widgets,
                             std::function<void()> add_folder,
                             std::function<void()> clear_monitoring,
                             std::function<void(const QString&)> directory_changed,
                             std::function<void(const QString&)> file_changed);
QWidget* create_settings_page(QWidget* parent, const QString& quarantine_directory);

} // namespace aegis::gui::pages

#include "analysis/file/file_scanner.hpp"
#include "detection/signatures/signature_database.hpp"
#include "gui/qt/pages/page_builders.hpp"
#include "response/quarantine/quarantine_store.hpp"
#include "monitoring/windows/process/process_snapshot.hpp"

#include <QApplication>
#include <QDateTime>
#include <QElapsedTimer>
#include <QColor>
#include <QDir>
#include <QFileDialog>
#include <QFileSystemWatcher>
#include <QFileInfo>
#include <QDirIterator>
#include <QFutureWatcher>
#include <QHeaderView>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QMainWindow>
#include <QProcess>
#include <QPromise>
#include <QPushButton>
#include <QStandardPaths>
#include <QStorageInfo>
#include <QSystemTrayIcon>
#include <QMenu>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QStackedWidget>
#include <QProgressBar>
#include <QPropertyAnimation>
#include <QGraphicsOpacityEffect>
#include <QTextEdit>
#include <QStatusBar>
#include <QTimer>
#include <QAbstractItemView>
#include <QClipboard>
#include <QQueue>
#include <QSet>
#include <QHash>
#include <utility>
#include <QtConcurrent/QtConcurrentRun>

#include <algorithm>
#include <filesystem>
#include <memory>
#include <atomic>
#include <chrono>
#include <vector>

namespace {

using aegis::analysis::file::ScanSummary;
using aegis::analysis::file::ScannedFile;

QString app_file(const QString& relative)
{
    return QDir(QCoreApplication::applicationDirPath()).filePath(relative);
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

QString human_size(quint64 bytes)
{
    const QStringList units{QStringLiteral("Б"), QStringLiteral("КБ"), QStringLiteral("МБ"), QStringLiteral("ГБ"), QStringLiteral("ТБ")};
    double value = static_cast<double>(bytes);
    qsizetype unit = 0;
    while (value >= 1024.0 && unit + 1 < units.size()) {
        value /= 1024.0;
        ++unit;
    }
    return QStringLiteral("%1 %2").arg(value, 0, 'f', unit == 0 ? 0 : 1).arg(units[unit]);
}

struct ScanProgressState {
    std::atomic_size_t completed{};
    std::atomic_size_t total{};
    std::atomic_bool cancel_requested{};
};

class MainWindow final : public QMainWindow {
public:
    MainWindow()
        : signatures_(std::make_shared<aegis::detection::SignatureDatabase>()),
          quarantine_(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + "/quarantine")
    {
        setWindowTitle("Aegis — защита устройства");
        setWindowIcon(QIcon(app_file("icons/aegis-main.svg")));
        resize(1240, 800);
        setMinimumSize(980, 650);
        std::string db_error;
        signatures_loaded_ = signatures_->load(fs_path(app_file("signatures/sha256.txt")), &db_error);
        database_error_ = QString::fromStdString(db_error);
#ifdef Q_OS_WIN
        yara_executable_ = app_file("engine/yara64.exe");
#else
        yara_executable_ = app_file("engine/yara");
#endif
        yara_available_ = QFileInfo::exists(yara_executable_) && QFileInfo::exists(app_file("engine/rules.yarc"));

        watcher_ = new QFutureWatcher<ScanSummary>(this);
        connect(watcher_, &QFutureWatcher<ScanSummary>::finished, this, [this] { finish_scan(); });
        monitor_debounce_ = new QTimer(this);
        monitor_debounce_->setSingleShot(true);
        monitor_debounce_->setInterval(500);
        connect(monitor_debounce_, &QTimer::timeout, this, [this] { drain_monitor_pending(); });
        build_shell();
        page_transition_ = new QPropertyAnimation(this);
        page_transition_->setPropertyName("opacity");
        page_transition_->setDuration(180);
        page_transition_->setEasingCurve(QEasingCurve::OutCubic);
        scan_progress_timer_ = new QTimer(this);
        scan_progress_timer_->setInterval(40);
        scan_progress_animation_ = new QPropertyAnimation(progress_, "value", this);
        scan_progress_animation_->setDuration(120);
        scan_progress_animation_->setEasingCurve(QEasingCurve::OutCubic);
        connect(scan_progress_timer_, &QTimer::timeout, this, [this] {
            const std::size_t total = scan_progress_state_->total.load(std::memory_order_relaxed);
            if (total == 0) {
                progress_->setFormat("Обход каталогов…");
                return;
            }
            const std::size_t completed = std::min(scan_progress_state_->completed.load(std::memory_order_relaxed), total);
            const int target = static_cast<int>((completed * 900ULL) / total);
            if (target > progress_->value()) {
                scan_progress_animation_->stop();
                scan_progress_animation_->setStartValue(progress_->value());
                scan_progress_animation_->setEndValue(target);
                scan_progress_animation_->start();
            }
            QString progress_text = QString("Проверено %1 из %2 найденных файлов · %p%")
                .arg(completed).arg(total);
            if (completed == total) {
                progress_text = yara_available_ ? "Проверка файлов завершена · анализ YARA…" : "Завершение проверки…";
            }
            progress_->setFormat(progress_text);
        });
        show_page(0);
        refresh_overview();
    }

private:
    void build_shell()
    {
        auto* root = new QWidget(this);
        auto* root_layout = new QHBoxLayout(root);
        root_layout->setContentsMargins(0, 0, 0, 0);
        root_layout->setSpacing(0);

        auto* sidebar = new QWidget(root);
        sidebar->setObjectName("sidebar");
        sidebar->setFixedWidth(226);
        auto* side_layout = new QVBoxLayout(sidebar);
        side_layout->setContentsMargins(16, 20, 16, 18);
        auto* brand_line = new QHBoxLayout;
        auto* brand_icon = new QLabel(sidebar);
        brand_icon->setPixmap(QIcon(app_file("icons/aegis-main.svg")).pixmap(38, 38));
        auto* brand = new QLabel("AEGIS", sidebar);
        brand->setObjectName("brand");
        brand_line->addWidget(brand_icon);
        brand_line->addWidget(brand);
        brand_line->addStretch();
        side_layout->addLayout(brand_line);
        auto* subtitle = new QLabel("ЛОКАЛЬНАЯ ЗАЩИТА", sidebar);
        subtitle->setObjectName("sideCaption");
        side_layout->addWidget(subtitle);
        side_layout->addSpacing(25);

        navigation_ = new QListWidget(sidebar);
        navigation_->setObjectName("navigation");
        navigation_->addItems({"Обзор", "Проверка", "Процессы", "Карантин", "База знаний", "Мониторинг", "Настройки"});
        side_layout->addWidget(navigation_);
        connect(navigation_, &QListWidget::currentRowChanged, this,
                [this](int index) { show_page(index); });
        side_layout->addStretch();
        auto* version = new QLabel("AEGIS 0.2 · ЛОКАЛЬНЫЙ РЕЖИМ", sidebar);
        version->setObjectName("sideCaption");
        version->setWordWrap(true);
        side_layout->addWidget(version);

        auto* content = new QWidget(root);
        auto* content_layout = new QVBoxLayout(content);
        content_layout->setContentsMargins(30, 22, 30, 24);
        auto* top = new QHBoxLayout;
        page_title_ = new QLabel("Обзор", content);
        page_title_->setObjectName("pageTitle");
        top->addWidget(page_title_);
        top->addStretch();
        status_pill_ = new QLabel("●  Проверка не запущена", content);
        status_pill_->setObjectName("statusPill");
        top->addWidget(status_pill_);
        content_layout->addLayout(top);

        pages_ = new QStackedWidget(content);
        aegis::gui::pages::OverviewWidgets overview;
        pages_->addWidget(aegis::gui::pages::create_overview_page(pages_, overview,
            [this] { start_quick_scan(); }, [this] { start_full_scan(); }, [this] { choose_scan(); }));
        hero_title_ = overview.hero_title;
        hero_text_ = overview.hero_text;
        files_card_ = overview.files_card;
        threats_card_ = overview.threats_card;
        base_card_ = overview.base_card;
        overview_results_ = overview.results;

        aegis::gui::pages::ScanWidgets scan;
        pages_->addWidget(aegis::gui::pages::create_scan_page(pages_, scan,
            [this] { choose_scan(); }, [this] { start_quick_scan(); }, [this] { start_full_scan(); },
            [this] { scan_progress_state_->cancel_requested.store(true, std::memory_order_relaxed); scan_cancel_button_->setEnabled(false); },
            [this] { quarantine_selected(); }));
        progress_ = scan.progress;
        scan_cancel_button_ = scan.cancel;
        scan_summary_ = scan.summary;
        results_ = scan.results;

        aegis::gui::pages::ProcessWidgets processes;
        pages_->addWidget(aegis::gui::pages::create_process_page(pages_, processes,
            [this] { refresh_processes(); }));
        process_refresh_button_ = processes.refresh;
        process_display_snapshot_ = std::move(processes.display_snapshot);
        process_snapshot_watcher_ = new QFutureWatcher<aegis::monitoring::windows::ProcessSnapshot>(this);
        connect(process_snapshot_watcher_, &QFutureWatcher<aegis::monitoring::windows::ProcessSnapshot>::resultReadyAt,
                this, [this](int index) {
            if (process_display_snapshot_) process_display_snapshot_(process_snapshot_watcher_->resultAt(index));
        });
        connect(process_snapshot_watcher_, &QFutureWatcher<aegis::monitoring::windows::ProcessSnapshot>::progressValueChanged,
                this, [this](int done) {
            const int total = process_snapshot_watcher_->progressMaximum();
            if (total > 0) statusBar()->showMessage(QString("Проверка файлов процессов: %1 из %2…").arg(done).arg(total));
        });
        connect(process_snapshot_watcher_, &QFutureWatcher<aegis::monitoring::windows::ProcessSnapshot>::finished,
                this, [this] {
            process_refresh_button_->setEnabled(true);
            statusBar()->showMessage("Снимок процессов и оценки файлов обновлены.", 3000);
        });

        aegis::gui::pages::QuarantineWidgets quarantine;
        pages_->addWidget(aegis::gui::pages::create_quarantine_page(pages_, quarantine,
            [this] { quarantine_file(); }, [this] { restore_selected(); }, [this] { remove_quarantined(); }));
        quarantine_table_ = quarantine.table;

        aegis::gui::pages::IntelWidgets intel;
        pages_->addWidget(aegis::gui::pages::create_intel_page(pages_, intel));
        intel_text_ = intel.text;

        aegis::gui::pages::MonitorWidgets monitor;
        pages_->addWidget(aegis::gui::pages::create_monitor_page(pages_, monitor,
            [this] { add_monitor_folder(); }, [this] { clear_monitoring(); },
            [this](const QString& path) { register_monitor_tree(path); enqueue_monitor_path(path); },
            [this](const QString& path) {
                if (QFileInfo::exists(path) && !monitor_watcher_->files().contains(path)) monitor_watcher_->addPath(path);
                enqueue_monitor_path(path);
            }));
        monitor_status_ = monitor.status;
        monitor_results_ = monitor.results;
        monitor_events_ = monitor.events;
        monitor_watcher_ = monitor.watcher;

        pages_->addWidget(aegis::gui::pages::create_settings_page(pages_, quarantine_.directory()));
        for (int i = 0; i < pages_->count(); ++i) {
            auto* effect = new QGraphicsOpacityEffect(pages_->widget(i));
            effect->setOpacity(1.0);
            pages_->widget(i)->setGraphicsEffect(effect);
            page_effects_.push_back(effect);
        }
        content_layout->addWidget(pages_, 1);

        root_layout->addWidget(sidebar);
        root_layout->addWidget(content, 1);
        setCentralWidget(root);
        setStyleSheet(style_sheet());
        setup_tray_icon();
    }

    void setup_tray_icon()
    {
        if (!QSystemTrayIcon::isSystemTrayAvailable()) return;
        tray_icon_ = new QSystemTrayIcon(QIcon(app_file("icons/tray/tray-disabled.svg")), this);
        tray_icon_->setToolTip("Aegis — проверка файлов по запросу");
        auto* menu = new QMenu(this);
        QAction* open_action = menu->addAction("Открыть Aegis");
        QAction* scan_action = menu->addAction("Запустить быструю проверку");
        QAction* quarantine_action = menu->addAction("Открыть карантин");
        menu->addSeparator();
        QAction* quit_action = menu->addAction("Выход");
        connect(open_action, &QAction::triggered, this, [this] {
            showNormal();
            raise();
            activateWindow();
        });
        connect(scan_action, &QAction::triggered, this, [this] { start_quick_scan(); });
        connect(quarantine_action, &QAction::triggered, this, [this] {
            show_page(3);
            showNormal();
            raise();
            activateWindow();
        });
        connect(quit_action, &QAction::triggered, qApp, &QApplication::quit);
        connect(tray_icon_, &QSystemTrayIcon::activated, this,
                [this](QSystemTrayIcon::ActivationReason reason) {
                    if (reason == QSystemTrayIcon::DoubleClick) {
                        showNormal();
                        raise();
                        activateWindow();
                    }
                });
        tray_icon_->setContextMenu(menu);
        tray_icon_->show();
    }

    void set_tray_state(const QString& icon, const QString& tooltip)
    {
        if (tray_icon_ == nullptr) return;
        tray_icon_->setIcon(QIcon(app_file(icon)));
        tray_icon_->setToolTip(tooltip);
    }

    void show_page(qsizetype index)
    {
        if (index < 0 || index >= pages_->count()) return;
        if (page_transition_ != nullptr) {
            page_transition_->stop();
            for (auto* effect : page_effects_) effect->setOpacity(1.0);
            page_effects_[index]->setOpacity(0.0);
            page_transition_->setTargetObject(page_effects_[index]);
            page_transition_->setStartValue(0.0);
            page_transition_->setEndValue(1.0);
            page_transition_->start();
        }
        pages_->setCurrentIndex(static_cast<int>(index));
        navigation_->setCurrentRow(static_cast<int>(index));
        page_title_->setText(navigation_->item(static_cast<int>(index))->text());
        if (index == 2) refresh_processes();
        if (index == 3) refresh_quarantine();
        if (index == 4) refresh_intel();
    }

    void start_quick_scan()
    {
        QStringList paths;
        for (const auto location : {QStandardPaths::DownloadLocation, QStandardPaths::DesktopLocation,
                                    QStandardPaths::DocumentsLocation, QStandardPaths::TempLocation,
                                    QStandardPaths::GenericDataLocation, QStandardPaths::AppDataLocation,
                                    QStandardPaths::AppLocalDataLocation}) {
            const QString path = QStandardPaths::writableLocation(location);
            if (!path.isEmpty() && QFileInfo::exists(path) && !paths.contains(path)) paths.push_back(path);
        }
#ifdef Q_OS_WIN
        const QString user_appdata = qEnvironmentVariable("APPDATA");
        const QString local_appdata = qEnvironmentVariable("LOCALAPPDATA");
        const QString common_appdata = qEnvironmentVariable("PROGRAMDATA");
        for (const QString& path : {user_appdata, local_appdata, common_appdata})
            if (!path.isEmpty() && QFileInfo::exists(path) && !paths.contains(path)) paths.push_back(path);
        const QString startup_user = QDir(user_appdata).filePath("Microsoft/Windows/Start Menu/Programs/Startup");
        const QString startup_common = QDir(common_appdata).filePath("Microsoft/Windows/Start Menu/Programs/StartUp");
        for (const QString& path : {startup_user, startup_common})
            if (!path.isEmpty() && QFileInfo::exists(path) && !paths.contains(path)) paths.push_back(path);
        const QString windows_drivers = QDir(qEnvironmentVariable("WINDIR")).filePath("System32/drivers");
        if (QFileInfo::exists(windows_drivers) && !paths.contains(windows_drivers)) paths.push_back(windows_drivers);
#endif
        std::vector<std::filesystem::path> roots;
        for (const QString& path : paths) roots.push_back(fs_path(path));
        start_scan(std::move(roots), "Быстрая проверка", false, false,
                   std::chrono::minutes(9) + std::chrono::seconds(30));
    }

    void start_full_scan()
    {
        std::vector<std::filesystem::path> roots;
        QSet<QString> seen;
        for (const QStorageInfo& volume : QStorageInfo::mountedVolumes()) {
            if (!volume.isValid() || !volume.isReady()) continue;
            const QString root = QDir::cleanPath(volume.rootPath());
            if (root.isEmpty() || root.startsWith(QStringLiteral("//"))) continue;

            const QString key = root.toCaseFolded();
            if (seen.contains(key)) continue;
            const QFileInfo root_info(root);
            if (!root_info.exists() || !root_info.isDir()) continue;

            seen.insert(key);
            roots.push_back(fs_path(root));
        }
        if (roots.empty()) {
            QMessageBox::warning(this, "Полная проверка", "Не удалось найти готовые локальные диски для проверки.");
            return;
        }
        start_scan(std::move(roots), "Полная проверка");
    }

    void choose_scan()
    {
        QMessageBox chooser(this);
        chooser.setWindowTitle("Выборочная проверка");
        chooser.setText("Что проверить?");
        auto* file_button = chooser.addButton("Файл", QMessageBox::AcceptRole);
        auto* folder_button = chooser.addButton("Папка", QMessageBox::AcceptRole);
        chooser.addButton(QMessageBox::Cancel);
        chooser.exec();
        QString path;
        if (chooser.clickedButton() == file_button) {
            path = QFileDialog::getOpenFileName(this, "Выбери файл для проверки");
        } else if (chooser.clickedButton() == folder_button) {
            path = QFileDialog::getExistingDirectory(this, "Выбери папку для проверки");
        }
        if (!path.isEmpty()) start_scan({fs_path(path)}, "Выборочная проверка");
    }

    void start_scan(std::vector<std::filesystem::path> roots, const QString& name)
    {
        start_scan(std::move(roots), name, false, false);
    }

    void start_scan(std::vector<std::filesystem::path> roots, const QString& name,
                    bool monitor_mode, bool skip_page_change,
                    std::chrono::milliseconds time_limit = std::chrono::milliseconds::zero())
    {
        if (watcher_->isRunning()) return;
        if (!signatures_loaded_) {
            QMessageBox::critical(this, "База сигнатур недоступна", database_error_);
            return;
        }
        if (roots.empty()) {
            QMessageBox::information(this, "Нет путей", "Не найдено доступных каталогов для проверки.");
            return;
        }
        last_scan_name_ = name;
        monitor_scan_active_ = monitor_mode;
        if (!skip_page_change) show_page(1);
        results_->setRowCount(0);
        overview_results_->setRowCount(0);
        scan_progress_animation_->stop();
        progress_->setRange(0, 1000);
        progress_->setValue(0);
        progress_->setFormat("Подготовка списка файлов…");
        scan_progress_state_->completed.store(0, std::memory_order_relaxed);
        scan_progress_state_->total.store(0, std::memory_order_relaxed);
        scan_progress_state_->cancel_requested.store(false, std::memory_order_relaxed);
        scan_cancel_button_->setEnabled(true);
        scan_elapsed_.start();
        scan_progress_timer_->start();
        scan_summary_->setText("Aegis считает хеши и анализирует содержимое файлов.");
        status_pill_->setText("●  Идёт проверка");
        status_pill_->setObjectName("statusPillActive");
        status_pill_->style()->unpolish(status_pill_);
        status_pill_->style()->polish(status_pill_);
        set_tray_state("icons/tray/tray-scanning.svg", "Aegis — идёт проверка");
        const auto signatures = signatures_;
        const bool use_yara = yara_available_;
        const auto yara_exe = fs_path(yara_executable_);
        const auto yara_rules = fs_path(app_file("engine/rules.yarc"));
        const auto progress_state = scan_progress_state_;
        watcher_->setFuture(QtConcurrent::run([progress_state, roots = std::move(roots), signatures, use_yara, yara_exe, yara_rules, time_limit] {
            return aegis::analysis::file::scan_paths(roots, *signatures,
                use_yara ? yara_exe : std::filesystem::path{},
                use_yara ? yara_rules : std::filesystem::path{},
                [progress_state](std::size_t completed, std::size_t total) {
                    progress_state->total.store(total, std::memory_order_relaxed);
                    progress_state->completed.store(completed, std::memory_order_relaxed);
                }, time_limit, [progress_state] {
                    return progress_state->cancel_requested.load(std::memory_order_relaxed);
                });
        }));
    }

    void finish_scan()
    {
        const ScanSummary summary = watcher_->result();
        scan_cancel_button_->setEnabled(false);
        scan_progress_timer_->stop();
        scan_progress_animation_->stop();
        progress_->setRange(0, 1000);
        if (summary.time_limit_reached || summary.cancelled) {
            const std::size_t total = scan_progress_state_->total.load(std::memory_order_relaxed);
            const std::size_t completed = scan_progress_state_->completed.load(std::memory_order_relaxed);
            progress_->setValue(total == 0 ? 0 : static_cast<int>((std::min(completed, total) * 950ULL) / total));
        } else {
            progress_->setValue(1000);
        }
        progress_->setFormat(summary.cancelled ? "Проверка отменена" : summary.time_limit_reached
            ? "Проверка завершена частично" : "Проверка завершена");
        int detections = 0;
        int shown_clean = 0;
        int omitted_rows = 0;
        for (const ScannedFile& file : summary.files) {
            const bool detected = is_detection(file);
            if (detected) ++detections;
            if (detected || shown_clean < 100) {
                if (!detected) ++shown_clean;
                if (results_->rowCount() < 5000) add_result(results_, file);
                else ++omitted_rows;
                if (overview_results_->rowCount() < 100) add_result(overview_results_, file);
            }
        }
        const QString state = detections == 0 ? "Угроз не найдено" : QString("Найдено совпадений: %1").arg(detections);
        QString summary_text = QString("%1 · файлов: %2 · объём: %3 · ошибок: %4 · пропущено: %5 · YARA: %6")
            .arg(state).arg(summary.files.size()).arg(human_size(summary.total_bytes))
            .arg(summary.errors.size()).arg(summary.skipped_count)
            .arg(yara_available_ ? "включена" : "недоступна");
        QStringList error_details;
        for (const auto& error : summary.errors) {
            const QString path = error.path.empty()
                ? QStringLiteral("Компонент анализа")
                : QString::fromStdU16String(error.path.u16string());
            error_details.push_back(path + ": " + QString::fromStdString(error.message));
        }
        scan_summary_->setToolTip(error_details.join('\n'));
        if (omitted_rows != 0) summary_text += QString(" · не показано строк: %1").arg(omitted_rows);
        if (summary.time_limit_reached) summary_text += " · проверка завершена частично, обработаны не все файлы";
        if (summary.cancelled) summary_text += " · остановлена пользователем";
        scan_summary_->setText(summary_text);
        status_pill_->setText(detections == 0 ? "●  Проверка завершена" : "●  Требует внимания");
        status_pill_->setObjectName(detections == 0 ? "statusPill" : "statusPillAlert");
        status_pill_->style()->unpolish(status_pill_);
        status_pill_->style()->polish(status_pill_);
        if (detections != 0) {
            set_tray_state("icons/tray/tray-threat.svg", "Aegis — найдены совпадения");
            if (tray_icon_ != nullptr) {
                tray_icon_->showMessage("Aegis нашёл совпадения", QString("Проверка обнаружила %1 файлов с признаками угрозы.").arg(detections), QSystemTrayIcon::Warning, 5000);
            }
        } else if (!summary.errors.empty()) {
            set_tray_state("icons/tray/tray-warning.svg", "Aegis — проверка завершилась с ошибками");
        } else {
            set_tray_state("icons/tray/tray-disabled.svg", "Aegis — проверка файлов по запросу");
        }
        files_checked_ = summary.files.size();
        detections_found_ = detections;
        refresh_overview();
        if (monitor_scan_active_) {
            monitor_results_->setText(QString("Проверено после изменения: %1 · совпадений: %2 · ошибок: %3")
                .arg(summary.files.size()).arg(detections).arg(summary.errors.size()));
            log_monitor_event(monitor_current_path_, detections == 0 ? "Проверка завершена" :
                QString("Найдено совпадений: %1").arg(detections));
            monitor_queued_.remove(monitor_current_path_);
            monitor_scan_active_ = false;
            monitor_current_path_.clear();
            start_next_monitor_scan();
        }
        if (summary.files.empty() && !summary.errors.empty()) {
            const auto& first_error = summary.errors.front();
            QString details = QString::fromStdString(first_error.message);
            if (!first_error.path.empty()) details = QString::fromStdU16String(first_error.path.u16string()) + "\n" + details;
            QMessageBox::warning(this, "Проверка завершилась с ошибками", details);
        }
    }

    void add_monitor_folder()
    {
        const QString root = QFileDialog::getExistingDirectory(this, "Выбери папку для наблюдения");
        if (root.isEmpty() || monitor_roots_.contains(root, Qt::CaseInsensitive)) return;
        monitor_roots_.push_back(root);
        register_monitor_tree(root);
        monitor_status_->setText(QString("Папок: %1 · объектов под наблюдением: %2")
            .arg(monitor_roots_.size())
            .arg(monitor_watcher_->directories().size() + monitor_watcher_->files().size()));
        log_monitor_event(root, "Наблюдение включено");
    }

    void register_monitor_tree(const QString& root)
    {
        if (monitor_watcher_ == nullptr || !QFileInfo(root).isDir()) return;
        QStringList candidates{root};
        QDirIterator iterator(root, QDir::AllEntries | QDir::NoDotAndDotDot, QDirIterator::Subdirectories);
        while (iterator.hasNext() && candidates.size() < 4000) {
            const QString path = iterator.next();
            const QFileInfo info = iterator.fileInfo();
            if (info.isDir() || info.isFile()) candidates.push_back(path);
        }
        const QStringList watched_directories = monitor_watcher_->directories();
        const QStringList watched_files = monitor_watcher_->files();
        QStringList fresh;
        for (const QString& path : candidates) {
            if (!watched_directories.contains(path) && !watched_files.contains(path)) fresh.push_back(path);
        }
        monitor_watcher_->addPaths(fresh);
    }

    void clear_monitoring()
    {
        if (monitor_watcher_ != nullptr) {
            monitor_watcher_->removePaths(monitor_watcher_->directories());
            monitor_watcher_->removePaths(monitor_watcher_->files());
        }
        monitor_roots_.clear();
        monitor_pending_.clear();
        monitor_queued_.clear();
        monitor_queue_.clear();
        monitor_current_path_.clear();
        monitor_scan_active_ = false;
        monitor_status_->setText("Наблюдение остановлено");
        log_monitor_event("—", "Наблюдение остановлено");
    }

    void enqueue_monitor_path(const QString& path)
    {
        if (monitor_roots_.isEmpty() || monitor_queued_.contains(path)) return;
        monitor_pending_.insert(path);
        monitor_queued_.insert(path);
        if (!monitor_debounce_->isActive()) monitor_debounce_->start();
    }

    void drain_monitor_pending()
    {
        for (const QString& path : std::as_const(monitor_pending_)) monitor_queue_.enqueue(path);
        monitor_pending_.clear();
        start_next_monitor_scan();
    }

    void start_next_monitor_scan()
    {
        if (watcher_->isRunning() || monitor_queue_.isEmpty() || monitor_roots_.isEmpty()) return;
        monitor_current_path_ = monitor_queue_.dequeue();
        const QString path = monitor_current_path_;
        if (!QFileInfo::exists(path)) {
            log_monitor_event(path, "Файл удалён до проверки");
            monitor_queued_.remove(path);
            monitor_current_path_.clear();
            start_next_monitor_scan();
            return;
        }
        if (QFileInfo(path).isDir()) register_monitor_tree(path);
        start_scan({fs_path(path)}, "Наблюдение за папкой", true, true);
    }

    void log_monitor_event(const QString& path, const QString& state)
    {
        if (monitor_events_ == nullptr) return;
        const int row = monitor_events_->rowCount();
        monitor_events_->insertRow(row);
        monitor_events_->setItem(row, 0, new QTableWidgetItem(QDateTime::currentDateTime().toString("HH:mm:ss")));
        monitor_events_->setItem(row, 1, new QTableWidgetItem(path));
        monitor_events_->setItem(row, 2, new QTableWidgetItem(state));
        monitor_events_->scrollToBottom();
        while (monitor_events_->rowCount() > 500) monitor_events_->removeRow(0);
    }

    bool is_detection(const ScannedFile& file) const
    {
        return !file.signature_name.empty() || !file.yara_matches.empty() || file.heuristic_score >= 40;
    }

    void add_result(QTableWidget* table, const ScannedFile& file)
    {
        const int row = table->rowCount();
        table->insertRow(row);
        const QString verdict = (!file.signature_name.empty() || !file.yara_matches.empty() || file.heuristic_score >= 65) ? "Высокий риск" :
            (file.heuristic_score >= 40 ? "Средний" :
             (file.heuristic_score >= 15 ? "Низкий" : "Безопасно"));
        QString evidence;
        if (!file.signature_name.empty()) evidence += QString::fromStdString(file.signature_name);
        for (const auto& match : file.yara_matches) {
            if (!evidence.isEmpty()) evidence += "; ";
            evidence += QStringLiteral("YARA: ") + QString::fromStdString(match);
        }
        for (const auto& reason : file.heuristic_reasons) {
            if (!evidence.isEmpty()) evidence += "; ";
            evidence += QString::fromStdString(reason);
        }
        if (evidence.isEmpty()) evidence = "Совпадений нет";
        auto* verdict_item = new QTableWidgetItem(verdict);
        verdict_item->setData(Qt::UserRole, QString::fromStdU16String(file.path.u16string()));
        verdict_item->setData(Qt::UserRole + 1, QString::fromStdString(file.sha256));
        verdict_item->setData(Qt::UserRole + 2, !file.signature_name.empty() || !file.yara_matches.empty());
        verdict_item->setData(Qt::UserRole + 3, file.heuristic_score);
        if (verdict == "Высокий риск") verdict_item->setForeground(QColor("#ff8b9b"));
        else if (verdict == "Средний") verdict_item->setForeground(QColor("#ffd18a"));
        else if (verdict == "Низкий") verdict_item->setForeground(QColor("#a8d7e8"));
        else verdict_item->setForeground(QColor("#9de7da"));
        table->setItem(row, 0, verdict_item);
        table->setItem(row, 1, new QTableWidgetItem(QString::fromStdU16String(file.path.u16string())));
        table->setItem(row, 2, new QTableWidgetItem(human_size(file.size_bytes)));
        table->setItem(row, 3, new QTableWidgetItem(QString::fromStdString(file.sha256)));
        table->setItem(row, 4, new QTableWidgetItem(evidence));
        table->setRowHeight(row, 32);
    }

    void show_file_details(QTableWidget* table, int row)
    {
        if (!table->item(row, 0)) return;
        const QString detail = QString("Файл: %1\nSHA-256: %2\nРезультат: %3\nОценка эвристик: %4 из 100\n\nОбнаружено: %5\n\nОтсутствие совпадений не доказывает безопасность файла.")
            .arg(table->item(row, 1)->text(), table->item(row, 3)->text(), table->item(row, 0)->text())
            .arg(table->item(row, 0)->data(Qt::UserRole + 3).toInt())
            .arg(table->item(row, 4)->text());
        QMessageBox::information(this, "Результат анализа", detail);
    }

    void quarantine_selected()
    {
        const int row = results_->currentRow();
        if (row < 0 || !results_->item(row, 0) || !results_->item(row, 0)->data(Qt::UserRole + 2).toBool()) {
            QMessageBox::information(this, "Выбери находку", "Карантин доступен для файлов, совпавших с сигнатурой или правилом YARA. Эвристическое предупреждение сначала проверь вручную.");
            return;
        }
        const QString path = results_->item(row, 0)->data(Qt::UserRole).toString();
        const QString hash = results_->item(row, 0)->data(Qt::UserRole + 1).toString();
        if (QMessageBox::question(this, "Поместить файл в карантин?", "Файл будет перемещён из исходной папки. Продолжить?") != QMessageBox::Yes) return;
        QString error;
        if (!quarantine_.quarantine(path, hash, nullptr, &error)) {
            QMessageBox::critical(this, "Не удалось поместить файл в карантин", error);
            return;
        }
        results_->removeRow(row);
        refresh_quarantine();
        QMessageBox::information(this, "Готово", "Файл перемещён в карантин.");
    }

    void refresh_quarantine()
    {
        QString error;
        const auto items = quarantine_.records(&error);
        quarantine_table_->setRowCount(0);
        for (const auto& item : items) {
            const int row = quarantine_table_->rowCount();
            quarantine_table_->insertRow(row);
            quarantine_table_->setItem(row, 0, new QTableWidgetItem(item.original_path));
            quarantine_table_->setItem(row, 1, new QTableWidgetItem(item.sha256));
            quarantine_table_->setItem(row, 2, new QTableWidgetItem(item.added_at));
            quarantine_table_->setItem(row, 3, new QTableWidgetItem(item.id));
        }
        if (!error.isEmpty()) statusBar()->showMessage(error, 6000);
    }

    void quarantine_file()
    {
        const QString path = QFileDialog::getOpenFileName(this, "Выбери файл для карантина");
        if (path.isEmpty()) return;
        if (QMessageBox::question(this, "Поместить файл в карантин?",
            "Файл будет перемещён из исходной папки. Продолжить?") != QMessageBox::Yes) return;

        QString error;
        if (!quarantine_.quarantine(path, {}, nullptr, &error)) {
            QMessageBox::critical(this, "Не удалось поместить файл в карантин", error);
            return;
        }
        refresh_quarantine();
        QMessageBox::information(this, "Готово", "Файл перемещён в карантин.");
    }

    void remove_quarantined()
    {
        const int row = quarantine_table_->currentRow();
        if (row < 0 || !quarantine_table_->item(row, 3)) {
            QMessageBox::information(this, "Выбери запись", "Сначала выбери файл в карантине.");
            return;
        }
        if (QMessageBox::question(this, "Удалить файл из карантина?",
            "Файл будет удалён с диска без возможности восстановления. Продолжить?") != QMessageBox::Yes) return;

        QString error;
        if (!quarantine_.remove(quarantine_table_->item(row, 3)->text(), &error)) {
            QMessageBox::critical(this, "Не удалось удалить файл из карантина", error);
            return;
        }
        refresh_quarantine();
    }

    void restore_selected()
    {
        const int row = quarantine_table_->currentRow();
        if (row < 0 || !quarantine_table_->item(row, 3)) {
            QMessageBox::information(this, "Выбери запись", "Сначала выбери файл в списке карантина.");
            return;
        }
        QString error;
        if (!quarantine_.restore(quarantine_table_->item(row, 3)->text(), &error)) {
            QMessageBox::critical(this, "Не удалось восстановить файл", error);
            return;
        }
        refresh_quarantine();
    }

    void refresh_processes()
    {
        if (process_snapshot_watcher_ == nullptr || process_snapshot_watcher_->isRunning()) return;
        process_refresh_button_->setEnabled(false);
        statusBar()->showMessage("Собираю дерево процессов, подключения и оценки файлов…");
        const auto signatures = signatures_;
        const bool signatures_loaded = signatures_loaded_;
        const QString yara = yara_executable_;
        const QString rules = app_file("engine/rules.yarc");
        process_snapshot_watcher_->setFuture(QtConcurrent::run([signatures, signatures_loaded, yara, rules](QPromise<aegis::monitoring::windows::ProcessSnapshot>& promise) {
            auto snapshot = aegis::monitoring::windows::collect_process_snapshot();
            // Граф показываем сразу, оценки добавляются по мере проверки.
            promise.addResult(snapshot);
            if (!signatures_loaded) return;
            struct Verdict { QString hash; QString severity; QStringList reasons; };
            QHash<QString, Verdict> verdicts;
            const auto apply_verdicts = [&snapshot, &verdicts] {
                for (auto& process : snapshot.processes) {
                    const auto it = verdicts.constFind(process.path.toCaseFolded());
                    if (it == verdicts.cend()) continue;
                    process.sha256 = it->hash;
                    process.severity = it->severity;
                    process.reasons = it->reasons;
                }
            };
            QSet<QString> unique_paths;
            for (const auto& process : snapshot.processes)
                if (!process.path.isEmpty()) unique_paths.insert(process.path.toCaseFolded());
            promise.setProgressRange(0, static_cast<int>(unique_paths.size()));
            QSet<QString> checked;
            QElapsedTimer since_update;
            since_update.start();
            for (const auto& process : snapshot.processes) {
                if (promise.isCanceled()) return;
                if (process.path.isEmpty()) continue;
                const QString folded = process.path.toCaseFolded();
                if (checked.contains(folded)) continue;
                // Не перерисовываем граф после каждого файла: достаточно раза в 5 секунд.
                if (since_update.elapsed() >= 5000) {
                    apply_verdicts();
                    promise.addResult(snapshot);
                    since_update.restart();
                }
                promise.setProgressValue(static_cast<int>(checked.size()));
                checked.insert(folded);
                const auto result = aegis::analysis::file::scan_path(fs_path(process.path), *signatures,
                    fs_path(yara), fs_path(rules));
                if (result.files.empty()) continue;
                const auto& file = result.files.front();
                Verdict verdict;
                verdict.hash = QString::fromStdString(file.sha256);
                if (!file.signature_name.empty() || !file.yara_matches.empty()) {
                    verdict.severity = QStringLiteral("угроза");
                    if (!file.signature_name.empty()) verdict.reasons.push_back(QString::fromStdString(file.signature_name));
                    for (const auto& match : file.yara_matches) verdict.reasons.push_back(QString::fromStdString(match));
                } else if (file.heuristic_score >= 40) {
                    verdict.severity = QStringLiteral("подозрительно");
                    for (const auto& reason : file.heuristic_reasons) verdict.reasons.push_back(QString::fromStdString(reason));
                } else {
                    verdict.severity = QStringLiteral("нет находок");
                    if (file.heuristic_score > 0) verdict.reasons.push_back(QStringLiteral("Слабые эвристические признаки: %1/100").arg(file.heuristic_score));
                }
                verdicts.insert(folded, std::move(verdict));
            }
            apply_verdicts();
            promise.addResult(snapshot);
        }));
    }

    void refresh_intel()
    {
        const QString source = app_file("signatures/THREAT-SIGNATURES-NOTICE.md");
        intel_text_->setPlainText(QString("SHA-256 база: %1 записей\nСостояние базы: %2\nYARA движок: %3\n\nОсновной движок Aegis: SHA-256, энтропия и статические эвристики. YARA подключена как дополнительный источник правил.\n\nИсточник SHA-256 и YARA правил: MicroHealthLLC/threat-signatures. Снимок хранится локально; автоматическое обновление не включено.\n\nСканер проверяет только доступные для чтения файлы. Эвристики дают оценку риска и могут ошибаться. Отсутствие совпадения не является гарантией безопасности.")
            .arg(signatures_loaded_ ? signatures_->size() : 0)
            .arg(signatures_loaded_ ? "загружена" : "ошибка")
            .arg(yara_available_ ? "доступен" : "не найден"));
        Q_UNUSED(source);
    }

    void refresh_overview()
    {
        set_card_body(files_card_, QString::number(files_checked_));
        set_card_body(threats_card_, QString::number(detections_found_));
        set_card_body(base_card_, signatures_loaded_ ? QString::number(signatures_->size()) + " записей" : "Ошибка загрузки");
        hero_title_->setText(detections_found_ == 0 ? "Устройство готово к проверке" : "Проверка обнаружила совпадения");
    }

    void set_card_body(QWidget* box, const QString& value)
    {
        const auto labels = box->findChildren<QLabel*>();
        if (labels.size() > 1) labels[1]->setText(value);
    }

    QString style_sheet() const
    {
        return R"(
            QWidget { background: #10191f; color: #e4f0f3; font-family: "Segoe UI"; font-size: 10pt; }
            #sidebar { background: #0b141a; border-right: 1px solid #20323a; }
            #brand { color: #9de7da; font-size: 19pt; font-weight: 700; padding-left: 8px; }
            #sideCaption { color: #708790; font-size: 8pt; letter-spacing: 1px; padding-left: 10px; }
            #navigation { border: 0; background: transparent; outline: 0; color: #a9bdc3; }
            #navigation::item { border: 0; border-radius: 9px; padding: 11px 12px; }
            #navigation::item:hover { background: #18272e; color: #e4f0f3; }
            #navigation::item:selected { background: #1d383d; color: #a7eee0; font-weight: 600; }
            #pageTitle { font-size: 21pt; font-weight: 600; }
            #statusPill, #statusPillActive, #statusPillAlert { border-radius: 12px; padding: 7px 12px; color: #9de7da; background: #173238; }
            #statusPillActive { color: #b6e4ff; background: #173448; }
            #statusPillAlert { color: #ff9aab; background: #3e222a; }
            #hero { background: #17272e; border: 1px solid #284149; border-radius: 16px; padding: 14px; }
            #heroTitle { font-size: 20pt; font-weight: 600; color: #c9f3ea; }
            #heroText, #muted { color: #9aafb5; }
            #card { background: #16232a; border: 1px solid #253a42; border-radius: 12px; padding: 8px; }
            #cardTitle, #sectionTitle { font-size: 12pt; font-weight: 600; color: #c6e4e6; }
            QPushButton { background: #1b2b32; border: 1px solid #304851; border-radius: 9px; padding: 9px 14px; color: #d7e9ed; }
            QPushButton:hover { border-color: #75cbbd; background: #213940; }
            #primaryButton { color: #0b2427; background: #9de7da; border-color: #9de7da; font-weight: 700; }
            #primaryButton:hover { background: #b4f1e5; }
            #dangerButton { color: #ffd5dc; background: #3a242b; border-color: #75414b; }
            QTableWidget { background: #121e24; alternate-background-color: #16242a; border: 1px solid #273a42; border-radius: 9px; gridline-color: #203138; selection-background-color: #22504e; selection-color: #effbfc; }
            QTableWidget::item:selected { color: #effbfc; background-color: #22504e; }
            QHeaderView::section { background: #1b2b32; color: #a9c2c7; padding: 8px; border: 0; border-bottom: 1px solid #30464d; }
            QProgressBar { background: #16262d; border: 1px solid #284149; border-radius: 8px; text-align: center; padding: 3px; color: #b6d0d5; }
            QProgressBar::chunk { background: #69c5b7; border-radius: 6px; }
            QTextEdit { background: #142128; border: 1px solid #294048; border-radius: 10px; padding: 12px; }
            QScrollBar:vertical { width: 10px; background: #10191f; }
            QScrollBar::handle:vertical { background: #345059; border-radius: 5px; }
        )";
    }

    std::shared_ptr<aegis::detection::SignatureDatabase> signatures_;
    aegis::response::QuarantineStore quarantine_;
    QFutureWatcher<ScanSummary>* watcher_{};
    QSystemTrayIcon* tray_icon_{};
    QStackedWidget* pages_{};
    QListWidget* navigation_{};
    QLabel* page_title_{};
    QLabel* status_pill_{};
    QLabel* hero_title_{};
    QLabel* hero_text_{};
    QLabel* scan_summary_{};
    QTextEdit* intel_text_{};
    QWidget* files_card_{};
    QWidget* threats_card_{};
    QWidget* base_card_{};
    QProgressBar* progress_{};
    QPushButton* scan_cancel_button_{};
    QTableWidget* results_{};
    QTableWidget* overview_results_{};
    QPushButton* process_refresh_button_{};
    std::function<void(aegis::monitoring::windows::ProcessSnapshot)> process_display_snapshot_;
    QFutureWatcher<aegis::monitoring::windows::ProcessSnapshot>* process_snapshot_watcher_{};
    QTableWidget* quarantine_table_{};
    QFileSystemWatcher* monitor_watcher_{};
    QTimer* monitor_debounce_{};
    QTimer* scan_progress_timer_{};
    QElapsedTimer scan_elapsed_;
    QPropertyAnimation* scan_progress_animation_{};
    QPropertyAnimation* page_transition_{};
    QVector<QGraphicsOpacityEffect*> page_effects_;
    std::shared_ptr<ScanProgressState> scan_progress_state_{std::make_shared<ScanProgressState>()};
    QLabel* monitor_status_{};
    QLabel* monitor_results_{};
    QTableWidget* monitor_events_{};
    QStringList monitor_roots_;
    QSet<QString> monitor_pending_;
    QSet<QString> monitor_queued_;
    QQueue<QString> monitor_queue_;
    QString monitor_current_path_;
    QString database_error_;
    QString last_scan_name_;
    QString yara_executable_;
    bool signatures_loaded_{};
    bool yara_available_{};
    bool monitor_scan_active_{};
    quint64 files_checked_{};
    int detections_found_{};
};

} // namespace

namespace aegis::gui {
QMainWindow* create_main_window() { return new MainWindow; }
}

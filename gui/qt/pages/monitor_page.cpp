#include "gui/qt/pages/page_builders.hpp"

#include <QHBoxLayout>
#include <QHeaderView>
#include <QVBoxLayout>

namespace aegis::gui::pages {

QWidget* create_monitor_page(QWidget* parent, MonitorWidgets& widgets,
                             std::function<void()> add_folder,
                             std::function<void()> clear_monitoring,
                             std::function<void(const QString&)> directory_changed,
                             std::function<void(const QString&)> file_changed)
{
    auto* page = new QWidget(parent);
    auto* layout = new QVBoxLayout(page);
    auto* intro = new QLabel("Наблюдение за выбранными папками. При изменении или появлении файла Aegis запускает проверку. Эта функция не блокирует запуск файла и не заменяет драйвер защиты в реальном времени.", page);
    intro->setWordWrap(true);
    intro->setObjectName("muted");
    layout->addWidget(intro);

    auto* controls = new QHBoxLayout;
    widgets.status = new QLabel("Папки не выбраны", page);
    widgets.status->setObjectName("muted");
    auto* add = new QPushButton("Добавить папку", page);
    auto* clear = new QPushButton("Остановить наблюдение", page);
    controls->addWidget(widgets.status);
    controls->addStretch();
    controls->addWidget(add);
    controls->addWidget(clear);
    layout->addLayout(controls);
    QObject::connect(add, &QPushButton::clicked, page, add_folder);
    QObject::connect(clear, &QPushButton::clicked, page, clear_monitoring);

    widgets.results = new QLabel("Результат автоматической проверки появится здесь.", page);
    widgets.results->setObjectName("muted");
    widgets.results->setWordWrap(true);
    layout->addWidget(widgets.results);
    widgets.events = new QTableWidget(page);
    widgets.events->setEditTriggers(QAbstractItemView::NoEditTriggers);
    widgets.events->setColumnCount(3);
    widgets.events->setHorizontalHeaderLabels({"Время", "Путь", "Состояние"});
    widgets.events->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    widgets.events->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    widgets.events->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    layout->addWidget(widgets.events, 1);

    widgets.watcher = new QFileSystemWatcher(page);
    QObject::connect(widgets.watcher, &QFileSystemWatcher::directoryChanged,
                     page, std::move(directory_changed));
    QObject::connect(widgets.watcher, &QFileSystemWatcher::fileChanged,
                     page, std::move(file_changed));
    return page;
}

} // namespace aegis::gui::pages

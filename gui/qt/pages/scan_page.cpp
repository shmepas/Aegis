#include "gui/qt/pages/page_builders.hpp"
#include "gui/qt/pages/page_common.hpp"

#include <QHBoxLayout>
#include <QVBoxLayout>

namespace aegis::gui::pages {

QWidget* create_scan_page(QWidget* parent, ScanWidgets& widgets,
                          std::function<void()> choose_scan,
                          std::function<void()> quick_scan,
                          std::function<void()> full_scan,
                          std::function<void()> cancel_scan,
                          std::function<void()> quarantine_selected)
{
    auto* page = new QWidget(parent);
    auto* layout = new QVBoxLayout(page);
    auto* row = new QHBoxLayout;
    auto* selected = new QPushButton("Выборочная проверка…", page);
    auto* quick = new QPushButton("Быстрая", page);
    auto* full = new QPushButton("Полная", page);
    row->addWidget(selected);
    row->addWidget(quick);
    row->addWidget(full);
    row->addStretch();
    layout->addLayout(row);
    QObject::connect(selected, &QPushButton::clicked, page, choose_scan);
    QObject::connect(quick, &QPushButton::clicked, page, quick_scan);
    QObject::connect(full, &QPushButton::clicked, page, full_scan);

    auto* progress_row = new QHBoxLayout;
    widgets.progress = new QProgressBar(page);
    widgets.progress->setRange(0, 1000);
    widgets.progress->setValue(0);
    widgets.progress->setFormat("Ожидание запуска");
    progress_row->addWidget(widgets.progress, 1);
    widgets.cancel = new QPushButton("Отменить", page);
    widgets.cancel->setEnabled(false);
    progress_row->addWidget(widgets.cancel);
    layout->addLayout(progress_row);
    QObject::connect(widgets.cancel, &QPushButton::clicked, page, cancel_scan);
    widgets.summary = new QLabel("Результаты появятся после завершения проверки.", page);
    widgets.summary->setObjectName("muted");
    layout->addWidget(widgets.summary);
    widgets.results = make_results_table(page);
    layout->addWidget(widgets.results, 1);
    auto* quarantine = new QPushButton("Поместить выбранную находку в карантин", page);
    quarantine->setObjectName("dangerButton");
    layout->addWidget(quarantine, 0, Qt::AlignRight);
    QObject::connect(quarantine, &QPushButton::clicked, page, quarantine_selected);
    return page;
}

} // namespace aegis::gui::pages

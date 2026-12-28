#include "gui/qt/pages/page_builders.hpp"

#include <QAbstractItemView>
#include <QApplication>
#include <QClipboard>
#include <QHeaderView>
#include <QMenu>
#include <QVBoxLayout>

namespace aegis::gui::pages {

QWidget* create_process_page(QWidget* parent, ProcessWidgets& widgets,
                             std::function<void()> refresh_processes)
{
    auto* page = new QWidget(parent);
    auto* layout = new QVBoxLayout(page);
    auto* intro = new QLabel("Список процессов Windows на момент обновления. Aegis пока не перехватывает запуск и не блокирует процессы автоматически.", page);
    intro->setWordWrap(true);
    intro->setObjectName("muted");
    layout->addWidget(intro);
    widgets.table = new QTableWidget(page);
    widgets.table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    widgets.table->setColumnCount(3);
    widgets.table->setHorizontalHeaderLabels({"Процесс", "PID", "Состояние"});
    widgets.table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    widgets.table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    widgets.table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    widgets.table->setSelectionBehavior(QAbstractItemView::SelectRows);
    widgets.table->setSelectionMode(QAbstractItemView::SingleSelection);
    widgets.table->setContextMenuPolicy(Qt::CustomContextMenu);
    QObject::connect(widgets.table, &QWidget::customContextMenuRequested, page,
        [table = widgets.table, page, refresh_processes](const QPoint& position) {
            const QModelIndex index = table->indexAt(position);
            if (!index.isValid()) return;
            table->selectRow(index.row());
            const int row = index.row();
            QMenu menu(page);
            QAction* copy_name = menu.addAction("Копировать имя процесса");
            QAction* copy_pid = menu.addAction("Копировать PID");
            menu.addSeparator();
            QAction* refresh = menu.addAction("Обновить список");
            QAction* chosen = menu.exec(table->viewport()->mapToGlobal(position));
            if (chosen == copy_name && table->item(row, 0))
                QApplication::clipboard()->setText(table->item(row, 0)->text());
            else if (chosen == copy_pid && table->item(row, 1))
                QApplication::clipboard()->setText(table->item(row, 1)->text());
            else if (chosen == refresh) refresh_processes();
        });
    layout->addWidget(widgets.table, 1);
    widgets.refresh = new QPushButton("Обновить список", page);
    layout->addWidget(widgets.refresh, 0, Qt::AlignRight);
    QObject::connect(widgets.refresh, &QPushButton::clicked, page, refresh_processes);
    widgets.list_job = new QProcess(page);
    return page;
}

} // namespace aegis::gui::pages

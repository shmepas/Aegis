#include "gui/qt/pages/page_builders.hpp"

#include <QHBoxLayout>
#include <QHeaderView>
#include <QVBoxLayout>

namespace aegis::gui::pages {

QWidget* create_quarantine_page(QWidget* parent, QuarantineWidgets& widgets,
                                std::function<void()> add_file,
                                std::function<void()> restore,
                                std::function<void()> remove)
{
    auto* page = new QWidget(parent);
    auto* layout = new QVBoxLayout(page);
    auto* info = new QLabel("Карантин хранится в профиле пользователя. При восстановлении Aegis проверяет SHA-256 и не перезаписывает существующие файлы.", page);
    info->setWordWrap(true);
    info->setObjectName("muted");
    layout->addWidget(info);
    widgets.table = new QTableWidget(page);
    widgets.table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    widgets.table->setColumnCount(4);
    widgets.table->setHorizontalHeaderLabels({"Исходный путь", "SHA-256", "Добавлен", "ID"});
    widgets.table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    widgets.table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    widgets.table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    widgets.table->setColumnHidden(3, true);
    layout->addWidget(widgets.table, 1);
    auto* actions = new QHBoxLayout;
    auto* add = new QPushButton("Добавить файл в карантин…", page);
    auto* restore_button = new QPushButton("Восстановить выбранный файл", page);
    auto* remove_button = new QPushButton("Удалить из карантина", page);
    actions->addWidget(add);
    actions->addStretch();
    actions->addWidget(restore_button);
    actions->addWidget(remove_button);
    layout->addLayout(actions);
    QObject::connect(add, &QPushButton::clicked, page, add_file);
    QObject::connect(restore_button, &QPushButton::clicked, page, restore);
    QObject::connect(remove_button, &QPushButton::clicked, page, remove);
    return page;
}

} // namespace aegis::gui::pages

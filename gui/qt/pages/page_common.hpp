#pragma once

#include <QHeaderView>
#include <QLabel>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QWidget>

namespace aegis::gui::pages {

inline QWidget* card(const QString& title, const QString& body, QWidget* parent)
{
    auto* box = new QWidget(parent);
    box->setObjectName("card");
    auto* layout = new QVBoxLayout(box);
    auto* heading = new QLabel(title, box);
    heading->setObjectName("cardTitle");
    auto* text = new QLabel(body, box);
    text->setWordWrap(true);
    text->setObjectName("muted");
    layout->addWidget(heading);
    layout->addWidget(text);
    return box;
}

inline QTableWidget* make_results_table(QWidget* parent)
{
    auto* table = new QTableWidget(parent);
    table->setColumnCount(5);
    table->setHorizontalHeaderLabels({"Оценка", "Файл", "Размер", "SHA-256", "Обнаружено"});
    table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    table->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setAlternatingRowColors(true);
    return table;
}

} // namespace aegis::gui::pages

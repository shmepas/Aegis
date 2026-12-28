#include "gui/qt/pages/page_builders.hpp"
#include "gui/qt/pages/page_common.hpp"

#include <QHBoxLayout>
#include <QPushButton>
#include <QVBoxLayout>

namespace aegis::gui::pages {

QWidget* create_overview_page(QWidget* parent, OverviewWidgets& widgets,
                              std::function<void()> quick_scan,
                              std::function<void()> full_scan,
                              std::function<void()> choose_scan)
{
    auto* page = new QWidget(parent);
    auto* layout = new QVBoxLayout(page);
    auto* hero = new QWidget(page);
    hero->setObjectName("hero");
    auto* hero_layout = new QVBoxLayout(hero);
    widgets.hero_title = new QLabel("Устройство готово к проверке", hero);
    widgets.hero_title->setObjectName("heroTitle");
    widgets.hero_text = new QLabel("Запусти проверку файлов. Анализ выполняется на этом компьютере.", hero);
    widgets.hero_text->setObjectName("heroText");
    widgets.hero_text->setWordWrap(true);
    hero_layout->addWidget(widgets.hero_title);
    hero_layout->addWidget(widgets.hero_text);
    auto* actions = new QHBoxLayout;
    auto* quick = new QPushButton("Быстрая проверка", hero);
    quick->setObjectName("primaryButton");
    auto* full = new QPushButton("Полная проверка", hero);
    auto* choose = new QPushButton("Выбрать файлы или папку", hero);
    actions->addWidget(quick);
    actions->addWidget(full);
    actions->addWidget(choose);
    actions->addStretch();
    hero_layout->addSpacing(12);
    hero_layout->addLayout(actions);
    QObject::connect(quick, &QPushButton::clicked, page, quick_scan);
    QObject::connect(full, &QPushButton::clicked, page, full_scan);
    QObject::connect(choose, &QPushButton::clicked, page, choose_scan);
    layout->addWidget(hero);

    auto* cards = new QHBoxLayout;
    widgets.files_card = card("Файлы проверены", "0", page);
    widgets.threats_card = card("Найдено совпадений", "0", page);
    widgets.base_card = card("Локальные сигнатуры", "Загрузка…", page);
    cards->addWidget(widgets.files_card);
    cards->addWidget(widgets.threats_card);
    cards->addWidget(widgets.base_card);
    layout->addLayout(cards);

    auto* recent_label = new QLabel("Последняя проверка", page);
    recent_label->setObjectName("sectionTitle");
    layout->addWidget(recent_label);
    widgets.results = make_results_table(page);
    layout->addWidget(widgets.results, 1);
    return page;
}

} // namespace aegis::gui::pages

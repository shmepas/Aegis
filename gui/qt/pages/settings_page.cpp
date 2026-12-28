#include "gui/qt/pages/page_builders.hpp"
#include "gui/qt/pages/page_common.hpp"

#include <QVBoxLayout>

namespace aegis::gui::pages {

QWidget* create_settings_page(QWidget* parent, const QString& quarantine_directory)
{
    auto* page = new QWidget(parent);
    auto* layout = new QVBoxLayout(page);
    layout->addWidget(card("Каталог карантина", quarantine_directory, page));
    layout->addWidget(card("Базы обнаружения", "Сигнатуры SHA-256 и YARA загружаются из каталога рядом с aegis.exe. Обновление выполняется вручную.", page));
    layout->addWidget(card("Сбор данных", "Сканирование выполняется локально. Файлы и хеши не отправляются в облачные сервисы.", page));
    layout->addStretch();
    return page;
}

} // namespace aegis::gui::pages

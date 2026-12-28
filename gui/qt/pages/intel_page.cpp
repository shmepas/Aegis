#include "gui/qt/pages/page_builders.hpp"

#include <QVBoxLayout>

namespace aegis::gui::pages {

QWidget* create_intel_page(QWidget* parent, IntelWidgets& widgets)
{
    auto* page = new QWidget(parent);
    auto* layout = new QVBoxLayout(page);
    auto* heading = new QLabel("Локальные данные обнаружения", page);
    heading->setObjectName("sectionTitle");
    layout->addWidget(heading);
    widgets.text = new QTextEdit(page);
    widgets.text->setReadOnly(true);
    layout->addWidget(widgets.text, 1);
    return page;
}

} // namespace aegis::gui::pages

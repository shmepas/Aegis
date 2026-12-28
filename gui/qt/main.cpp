#include "gui/qt/main_window.hpp"

#include <QApplication>

int main(int argc, char* argv[])
{
    QApplication app(argc, argv);
    QApplication::setOrganizationName("Aegis");
    QApplication::setApplicationName("Aegis");
    auto* window = aegis::gui::create_main_window();
    window->show();
    return app.exec();
}

#include "installer/core/install_transaction.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <tlhelp32.h>

#include <QApplication>
#include <QCheckBox>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QMessageBox>
#include <QMovie>
#include <QProgressBar>
#include <QProcess>
#include <QPushButton>
#include <QStandardPaths>
#include <QStackedWidget>
#include <QTextBrowser>
#include <QVBoxLayout>

#include <algorithm>
#include <filesystem>
#include <string>
#include <vector>

namespace {

    constexpr wchar_t inno_app_id[] = L"{5F167D04-D2AA-4FC7-A7CD-1FC633A9AD12}_is1";
    constexpr wchar_t uninstall_key[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Aegis-Preview";

    std::filesystem::path install_path()
    {
        const QString local = qEnvironmentVariable("LOCALAPPDATA");
        return std::filesystem::path(QDir(local).filePath("Programs/Aegis").toStdWString());
    }

    bool key_exists(HKEY root, const wchar_t* path)
    {
        HKEY key{};
        const LONG result = RegOpenKeyExW(root, path, 0, KEY_READ | KEY_WOW64_32KEY, &key);
        if (result == ERROR_SUCCESS) { RegCloseKey(key); return true; }
        const LONG native = RegOpenKeyExW(root, path, 0, KEY_READ | KEY_WOW64_64KEY, &key);
        if (native == ERROR_SUCCESS) RegCloseKey(key);
        return native == ERROR_SUCCESS;
    }

    bool inno_exists()
    {
        return key_exists(HKEY_CURRENT_USER, inno_app_id) || key_exists(HKEY_LOCAL_MACHINE, inno_app_id);
    }

    bool aegis_running()
    {
        const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE) return true;
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        bool found = false;
        if (Process32FirstW(snapshot, &entry)) {
            do {
                if (_wcsicmp(entry.szExeFile, L"Aegis.exe") == 0) {
                    found = true;
                    break;
                }
            } while (Process32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
        return found;
    }

    QString known_folder(REFKNOWNFOLDERID id)
    {
        PWSTR path = nullptr;
        if (SHGetKnownFolderPath(id, KF_FLAG_CREATE, nullptr, &path) != S_OK) return {};
        const QString result = QString::fromWCharArray(path);
        CoTaskMemFree(path);
        return result;
    }

    bool make_link(const QString& path, const QString& target)
    {
        const QString native_path = QDir::toNativeSeparators(path);
        const QString native_target = QDir::toNativeSeparators(target);
        const QString native_dir = QDir::toNativeSeparators(QFileInfo(target).absolutePath());
        const QString native_icon = QDir::toNativeSeparators(QDir(QFileInfo(target).absolutePath()).filePath("icons/aegis.ico"));

        if (QFileInfo::exists(native_path)) {
            QFile::remove(native_path);
        }

        const HRESULT com_init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        IShellLinkW* link = nullptr;
        if (CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link)) != S_OK) {
            if (com_init == S_OK || com_init == S_FALSE) CoUninitialize();
            return false;
        }
        link->SetPath(reinterpret_cast<LPCWSTR>(native_target.utf16()));
        link->SetWorkingDirectory(reinterpret_cast<LPCWSTR>(native_dir.utf16()));
        link->SetIconLocation(reinterpret_cast<LPCWSTR>(native_icon.utf16()), 0);
        IPersistFile* file = nullptr;
        const HRESULT queried = link->QueryInterface(IID_PPV_ARGS(&file));
        const HRESULT saved = queried == S_OK ? file->Save(reinterpret_cast<LPCWSTR>(native_path.utf16()), TRUE) : queried;
        if (file != nullptr) file->Release();
        link->Release();
        if (com_init == S_OK || com_init == S_FALSE) CoUninitialize();
        return saved == S_OK;
    }

    bool create_shortcuts(const QString& app, bool desktop)
    {
        const QString programs = known_folder(FOLDERID_Programs);
        const QString desktop_path = desktop ? known_folder(FOLDERID_Desktop) : QString{};
        if (programs.isEmpty() || (desktop && desktop_path.isEmpty())) return false;
        const QString menu = QDir(programs).filePath("Aegis");
        if (!QDir().mkpath(menu) || !make_link(QDir(menu).filePath("Aegis.lnk"), QDir(app).filePath("Aegis.exe"))) return false;
        return !desktop || make_link(QDir(desktop_path).filePath("Aegis.lnk"), QDir(app).filePath("Aegis.exe"));
    }

    bool register_install(const QString& app, QString& error)
    {
        HKEY key{};
        DWORD disposition{};
        const LONG opened = RegCreateKeyExW(HKEY_CURRENT_USER, uninstall_key, 0, nullptr, 0,
            KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &key, &disposition);
        if (opened != ERROR_SUCCESS) { error = QStringLiteral("Не удалось записать приложение в список установленных программ."); return false; }
        const auto set_string = [key](const wchar_t* name, const QString& value) {
            return RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.utf16()),
                static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
            };
        const QString native_app = QDir::toNativeSeparators(app);
        const QString native_exe = QDir::toNativeSeparators(QDir(app).filePath("Aegis.exe"));
        const QString native_uninstall = QDir::toNativeSeparators(QDir(app).filePath("AegisUninstall.exe"));
        const bool success = set_string(L"DisplayName", QStringLiteral("Aegis — предварительная сборка")) &&
            set_string(L"DisplayVersion", QStringLiteral("0.3.0-preview")) &&
            set_string(L"Publisher", QStringLiteral("Aegis Project")) &&
            set_string(L"InstallLocation", native_app) &&
            set_string(L"DisplayIcon", native_exe) &&
            set_string(L"UninstallString", QStringLiteral("\"%1\" --uninstall").arg(native_uninstall));
        const DWORD one = 1;
        const bool flags_ok = RegSetValueExW(key, L"NoModify", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&one), sizeof(one)) == ERROR_SUCCESS &&
            RegSetValueExW(key, L"NoRepair", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&one), sizeof(one)) == ERROR_SUCCESS;
        RegCloseKey(key);
        if (!success || !flags_ok) {
            RegDeleteKeyW(HKEY_CURRENT_USER, uninstall_key);
            error = QStringLiteral("Не удалось полностью записать параметры удаления.");
            return false;
        }
        return true;
    }

    class SetupWindow final : public QWidget {
    public:
        SetupWindow()
        {
            setWindowTitle(QStringLiteral("Aegis — установка"));
            setMinimumSize(860, 560);
            const QString app_dir = QCoreApplication::applicationDirPath();
            setWindowIcon(QIcon(QDir(app_dir).filePath("icons/aegis.ico")));
            auto* root = new QHBoxLayout(this);
            root->setContentsMargins(0, 0, 0, 0);
            root->setSpacing(0);
            auto* sidebar = new QFrame(this);
            sidebar->setObjectName("sidebar");
            sidebar->setFixedWidth(250);
            auto* sidebar_layout = new QVBoxLayout(sidebar);
            sidebar_layout->setContentsMargins(14, 14, 14, 14);
            auto* artwork = new QLabel(sidebar);
            artwork->setAlignment(Qt::AlignCenter);
            artwork->setMinimumHeight(190);
            auto* movie = new QMovie(QDir(app_dir).filePath("assets/installer/aegis_installer.gif"), QByteArray(), artwork);
            if (movie->isValid()) { artwork->setMovie(movie); movie->start(); }
            else artwork->setPixmap(QIcon(QDir(app_dir).filePath("icons/aegis.ico")).pixmap(128, 128));
            auto* brand = new QLabel(QStringLiteral("AEGIS"), sidebar);
            brand->setObjectName("brand");
            brand->setAlignment(Qt::AlignCenter);
            auto* subtitle = new QLabel(QStringLiteral("УСТАНОВКА ЗАЩИТЫ"), sidebar);
            subtitle->setObjectName("subtitle");
            subtitle->setAlignment(Qt::AlignCenter);
            sidebar_layout->addWidget(artwork, 1);
            sidebar_layout->addWidget(brand);
            sidebar_layout->addWidget(subtitle);
            sidebar_layout->addStretch(1);
            root->addWidget(sidebar);
            auto* body = new QWidget(this);
            auto* body_layout = new QVBoxLayout(body);
            body_layout->setContentsMargins(28, 24, 28, 20);
            body_layout->setSpacing(16);
            root->addWidget(body, 1);
            pages_ = new QStackedWidget(this);
            body_layout->addWidget(pages_, 1);
            auto* navigation = new QHBoxLayout;
            back_ = new QPushButton(QStringLiteral("Назад"), this);
            next_ = new QPushButton(QStringLiteral("Далее"), this);
            cancel_ = new QPushButton(QStringLiteral("Отмена"), this);
            navigation->addWidget(back_);
            navigation->addStretch(1);
            navigation->addWidget(cancel_);
            navigation->addWidget(next_);
            body_layout->addLayout(navigation);

            auto* welcome = new QLabel(QStringLiteral("Установка Aegis\n\nТолько для текущего пользователя.\n\nПапка установки:\n%LOCALAPPDATA%\\Programs\\Aegis\n\nНастройки и карантин хранятся отдельно."), pages_);
            welcome->setWordWrap(true);
            welcome->setAlignment(Qt::AlignCenter);
            pages_->addWidget(welcome);

            auto* license = new QWidget(pages_);
            auto* license_layout = new QVBoxLayout(license);
            auto* text = new QTextBrowser(license);
            QFile license_file(QDir(QCoreApplication::applicationDirPath()).filePath("LICENSE"));
            if (license_file.open(QIODevice::ReadOnly)) text->setPlainText(QString::fromUtf8(license_file.readAll()));
            accepted_ = new QCheckBox(QStringLiteral("Принимаю условия лицензии"), license);
            license_layout->addWidget(text, 1);
            license_layout->addWidget(accepted_);
            pages_->addWidget(license);

            auto* shortcuts = new QWidget(pages_);
            auto* shortcuts_layout = new QVBoxLayout(shortcuts);
            desktop_ = new QCheckBox(QStringLiteral("Создать ярлык на рабочем столе"), shortcuts);
            desktop_->setChecked(true);
            shortcuts_layout->addWidget(desktop_);
            shortcuts_layout->addStretch(1);
            pages_->addWidget(shortcuts);

            auto* progress_page = new QWidget(pages_);
            auto* progress_layout = new QVBoxLayout(progress_page);
            progress_label_ = new QLabel(QStringLiteral("Подготовка установки…"), progress_page);
            progress_ = new QProgressBar(progress_page);
            progress_->setRange(0, 0);
            progress_layout->addStretch(1);
            progress_layout->addWidget(progress_label_);
            progress_layout->addWidget(progress_);
            progress_layout->addStretch(1);
            pages_->addWidget(progress_page);

            auto* finished = new QWidget(pages_);
            auto* finished_layout = new QVBoxLayout(finished);
            finished_label_ = new QLabel(QStringLiteral("Aegis установлен."), finished);
            launch_ = new QCheckBox(QStringLiteral("Запустить Aegis"), finished);
            launch_->setChecked(true);
            finished_layout->addStretch(1);
            finished_layout->addWidget(finished_label_);
            finished_layout->addWidget(launch_);
            finished_layout->addStretch(1);
            pages_->addWidget(finished);

            back_->setEnabled(false);
            connect(back_, &QPushButton::clicked, this, [this] { pages_->setCurrentIndex(std::max(0, pages_->currentIndex() - 1)); update_buttons(); });
            connect(cancel_, &QPushButton::clicked, this, &QWidget::close);
            connect(next_, &QPushButton::clicked, this, [this] { advance(); });
            connect(accepted_, &QCheckBox::toggled, this, [this] { update_buttons(); });
            update_buttons();
            setStyleSheet(R"(
            QWidget { background: #10191e; color: #e4f0f3; font-family: "Segoe UI"; font-size: 10pt; }
            #sidebar { background: #0a1217; border-right: 1px solid #263c43; }
            #brand { color: #80dbc9; font-size: 23pt; font-weight: 700; letter-spacing: 2px; }
            #subtitle { color: #83a8b2; font-size: 8pt; letter-spacing: 1px; }
            QLabel { color: #d7e6eb; }
            QTextBrowser { background: #142329; border: 1px solid #2b474e; border-radius: 8px; padding: 10px; }
            QCheckBox { spacing: 9px; }
            QCheckBox::indicator { width: 18px; height: 18px; }
            QPushButton { background: #1b343a; color: #e7f8f6; border: 1px solid #31525a; border-radius: 8px; padding: 9px 18px; }
            QPushButton:hover { background: #25464b; border-color: #69cbb9; }
            QPushButton:disabled { color: #70858b; background: #172126; }
            QProgressBar { background: #142329; border: 1px solid #31525a; border-radius: 7px; height: 20px; text-align: center; }
            QProgressBar::chunk { background: #68c9b5; border-radius: 6px; }
        )");
        }
    private:
        void update_buttons()
        {
            const int page = pages_->currentIndex();
            back_->setEnabled(page > 0 && page < 3);
            cancel_->setVisible(page < 3);
            next_->setEnabled(page != 1 || accepted_->isChecked());
            next_->setText(page == 2 ? QStringLiteral("Установить") : (page == 4 ? QStringLiteral("Готово") : QStringLiteral("Далее")));
        }
        void advance()
        {
            if (pages_->currentIndex() < 2) { pages_->setCurrentIndex(pages_->currentIndex() + 1); update_buttons(); return; }
            if (pages_->currentIndex() == 2) { install(); return; }
            if (pages_->currentIndex() == 4) {
                if (launch_->isChecked()) QProcess::startDetached(QDir::toNativeSeparators(QDir(QString::fromStdWString(install_path().wstring())).filePath("Aegis.exe")), {});
                close();
            }
        }
        void install()
        {
            if (inno_exists()) { QMessageBox::information(this, QStringLiteral("Уже установлено"), QStringLiteral("Aegis уже установлен через Inno Setup. Сначала удалите прежнюю версию.")); return; }
            if (key_exists(HKEY_CURRENT_USER, uninstall_key)) { QMessageBox::information(this, QStringLiteral("Уже установлено"), QStringLiteral("Aegis уже установлен для этого пользователя.")); return; }
            if (aegis_running()) { QMessageBox::warning(this, QStringLiteral("Aegis запущен"), QStringLiteral("Закройте Aegis и запустите установщик снова.")); return; }
            pages_->setCurrentIndex(3);
            cancel_->setEnabled(false);
            QApplication::processEvents();
            const auto source = std::filesystem::path(QCoreApplication::applicationDirPath().toStdWString());
            const auto target = install_path();
            std::vector<aegis::installer::InstallFile> files;
            std::string error;
            if (!aegis::installer::read_manifest(source / L"aegis-payload.manifest", files, error) ||
                !aegis::installer::install_files(source, target, files, error)) {
                QMessageBox::critical(this, QStringLiteral("Не удалось установить Aegis"), QString::fromStdString(error));
                pages_->setCurrentIndex(2); cancel_->setEnabled(true); update_buttons(); return;
            }
            const QString app = QString::fromStdWString(target.wstring());
            QString error_text;
            if (!register_install(app, error_text)) {
                std::string ignored;
                aegis::installer::uninstall_files(target, ignored);
                QMessageBox::critical(this, QStringLiteral("Ошибка регистрации"), error_text);
                pages_->setCurrentIndex(2); cancel_->setEnabled(true); update_buttons(); return;
            }
            const bool shortcuts_ok = create_shortcuts(app, desktop_->isChecked());
            if (!shortcuts_ok) finished_label_->setText(QStringLiteral("Aegis установлен, но не удалось создать один или несколько ярлыков."));
            pages_->setCurrentIndex(4);
            update_buttons();
        }
        QStackedWidget* pages_{};
        QPushButton* back_{};
        QPushButton* next_{};
        QPushButton* cancel_{};
        QCheckBox* accepted_{};
        QCheckBox* desktop_{};
        QCheckBox* launch_{};
        QLabel* progress_label_{};
        QLabel* finished_label_{};
        QProgressBar* progress_{};
    };

} // namespace

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("Aegis Setup"));
    SetupWindow window;
    window.show();
    return app.exec();
}

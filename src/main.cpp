#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <QtWidgets>
#include "i18n.h"

struct Program { QString name, publisher, version, date, location, icon, uninstall, modify, key; HKEY root; REGSAM view; qulonglong kb; };

static QString regStr(HKEY k, const wchar_t* v) {
    wchar_t b[4096]; DWORD n = sizeof(b);
    if (RegGetValueW(k, nullptr, v, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, b, &n) != ERROR_SUCCESS) return {};
    return QString::fromWCharArray(b).trimmed();
}
static DWORD regNum(HKEY k, const wchar_t* v) {
    DWORD d = 0, n = sizeof(d); RegGetValueW(k, nullptr, v, RRF_RT_REG_DWORD, nullptr, &d, &n); return d;
}
static QList<Program> scan() {
    const wchar_t* base = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
    QList<Program> out; QSet<QString> seen;
    const std::pair<HKEY, REGSAM> src[] = {{HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY}, {HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY}, {HKEY_CURRENT_USER, 0}};
    for (auto [root, view] : src) {
        HKEY h; if (RegOpenKeyExW(root, base, 0, KEY_READ | view, &h) != ERROR_SUCCESS) continue;
        wchar_t sub[256]; DWORD len = 256;
        for (DWORD i = 0; RegEnumKeyExW(h, i, sub, &len, 0, 0, 0, 0) == ERROR_SUCCESS; ++i, len = 256) {
            HKEY k; if (RegOpenKeyExW(h, sub, 0, KEY_READ | view, &k) != ERROR_SUCCESS) continue;
            Program p{regStr(k, L"DisplayName"), regStr(k, L"Publisher"), regStr(k, L"DisplayVersion"), regStr(k, L"InstallDate"),
                regStr(k, L"InstallLocation"), regStr(k, L"DisplayIcon"), regStr(k, L"UninstallString"), regStr(k, L"ModifyPath"),
                QString::fromWCharArray(base) + "\\" + QString::fromWCharArray(sub), root, view, regNum(k, L"EstimatedSize")};
            bool hidden = regNum(k, L"SystemComponent") == 1 || !regStr(k, L"ParentKeyName").isEmpty();
            if (regNum(k, L"WindowsInstaller") == 1) p.uninstall = "msiexec.exe /x " + QString::fromWCharArray(sub);
            RegCloseKey(k);
            QString id = p.name + p.version;
            if (!p.name.isEmpty() && !hidden && !seen.contains(id)) { seen << id; out << p; }
        }
        RegCloseKey(h);
    }
    return out;
}
// يقسم سطر الأمر إلى ملف تنفيذي ومعاملات
static std::pair<QString, QString> split(QString c) {
    c = c.trimmed();
    if (c.startsWith('"')) { int e = c.indexOf('"', 1); return {c.mid(1, e - 1), c.mid(e + 1).trimmed()}; }
    int e = c.indexOf(".exe", 0, Qt::CaseInsensitive);
    if (e < 0) return {c, {}};
    return {c.left(e + 4), c.mid(e + 4).trimmed()};
}
// الأيقونة الحقيقية: DisplayIcon ثم ملف exe داخل مجلد التثبيت ثم أداة الإزالة
static QIcon realIcon(const Program& p) {
    QStringList tries;
    if (!p.icon.isEmpty()) tries << p.icon;
    if (!p.location.isEmpty())
        for (auto& f : QDir(QString(p.location).remove('"')).entryInfoList({"*.exe"}, QDir::Files, QDir::Size)) tries << f.filePath();
    tries << split(p.uninstall).first;
    for (QString s : tries) {
        int index = 0;
        auto m = QRegularExpression(",\\s*(-?\\d+)$").match(s);
        if (m.hasMatch()) { index = m.captured(1).toInt(); s.truncate(m.capturedStart()); }
        s.remove('"');
        if (s.contains("msiexec", Qt::CaseInsensitive)) continue;
        HICON h = nullptr;
        if (SHDefExtractIconW((LPCWSTR)QDir::toNativeSeparators(s).utf16(), index, 0, &h, nullptr, 48) == S_OK && h) {
            QIcon icon(QPixmap::fromImage(QImage::fromHICON(h))); DestroyIcon(h); return icon;
        }
    }
    SHSTOCKICONINFO si{sizeof(si)}; SHGetStockIconInfo(SIID_APPLICATION, SHGSI_ICON, &si);
    QIcon icon(QPixmap::fromImage(QImage::fromHICON(si.hIcon))); DestroyIcon(si.hIcon); return icon;
}
static bool run(const QString& command) {
    auto [exe, args] = split(command);
    SHELLEXECUTEINFOW e{sizeof(e)}; e.fMask = SEE_MASK_NOCLOSEPROCESS; e.nShow = SW_SHOWNORMAL;
    e.lpFile = (LPCWSTR)exe.utf16(); e.lpParameters = (LPCWSTR)args.utf16();
    if (!ShellExecuteExW(&e)) return false;
    if (e.hProcess) {
        while (MsgWaitForMultipleObjects(1, &e.hProcess, FALSE, INFINITE, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) qApp->processEvents();
        CloseHandle(e.hProcess);
    }
    return true;
}
static bool stillInstalled(const Program& p) {
    HKEY k; if (RegOpenKeyExW(p.root, (LPCWSTR)p.key.utf16(), 0, KEY_READ | p.view, &k) != ERROR_SUCCESS) return false;
    RegCloseKey(k); return true;
}
// لا نقترح حذف مجلد إلا إذا كان داخل مجلدات البرامج ولا يشاركه برنامج آخر
static bool safeLeftover(const QString& dir, const QList<Program>& all, const Program& self) {
    auto norm = [](QString s) { return QDir::cleanPath(QDir::fromNativeSeparators(s.remove('"'))).toLower(); };
    QString d = norm(dir);
    if (dir.isEmpty()) return false;
    bool inside = false;
    for (auto v : {"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"}) {
        QString r = norm(qEnvironmentVariable(v));
        if (d == r + "/programs" || d == r + "/microsoft" || d == r + "/common files") return false;
        if (!r.isEmpty() && d.startsWith(r + "/")) inside = true;
    }
    for (auto& o : all)
        if (o.key != self.key && !o.location.isEmpty() && (norm(o.location) + "/").startsWith(d + "/")) return false;
    return inside;
}

#include "deep.h"
#include "tools.h"
#include "apps.h"
#include "clean.h"
#include "orphan.h"
#include "utils.h"
#include "home.h"
#include "status.h"
#include "info.h"

static QString style(bool dark) {
    QString s = "QWidget{background:@bg;color:@fg;font:@FSpt 'Segoe UI'}"
        "QListWidget,QTreeWidget,QLineEdit{background:@card;border:1px solid @line;border-radius:8px;padding:6px}"
        "QListWidget::item,QTreeWidget::item{padding:7px}"
        "QListWidget::item:selected,QTreeWidget::item:selected{background:@sel;color:@fg}"
        "QHeaderView::section{background:@card;border:0;padding:8px}"
        "QPushButton{background:@accent;color:@on;border:0;border-radius:8px;padding:9px 20px}"
        "QPushButton:focus{border:2px solid @fg}";
    const QStringList n{"@bg", "@card", "@line", "@sel", "@accent", "@on", "@fg"};
    const QStringList c = dark ? QStringList{"#0F1A1C", "#172628", "#29403F", "#1F4A47", "#2DD4BF", "#06201D", "#E6F2F0"}
                               : QStringList{"#F4F7F6", "#FFFFFF", "#D5E2E0", "#CCEDE8", "#0F766E", "#FFFFFF", "#12292B"};
    for (int i = 0; i < n.size(); ++i) s.replace(n[i], c[i]);
    return s.replace("@FS", QString::number(prefs().value("font", 11).toInt()));
}

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    qInstallMessageHandler(logMessage);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    app.setLayoutDirection(Qt::RightToLeft);
    app.setWindowIcon(QIcon(":/app.png"));
    QSettings cfg("Tavrynexo", "UnInstaller");
    bool dark = cfg.value("dark", true).toBool();
    app.setStyleSheet(style(dark));

    QWidget win; win.setWindowTitle("Tavrynexo UnInstaller"); win.resize(1150, 720);
    auto* nav = new QListWidget; nav->setFixedWidth(230); nav->setIconSize({24, 24});
    auto* pages = new QStackedWidget;
    const QList<std::pair<QString, QString>> sections{{"overview", "app.overview"}, {"uninstall", "app.uninstall_programs"}, {"apps", "app.windows_apps"},
        {"extensions", "app.browser_extensions"}, {"startup", "app.startup"}, {"junk", "app.junk_cleaner"}, {"registry", "app.registry_cleaner"},
        {"privacy", "app.privacy"}, {"tools", "app.tools"}, {"settings", "app.settings"}, {"about", "app.about"}, {"help", "app.help"}};
    for (auto& [id, title] : sections) nav->addItem(new QListWidgetItem(QIcon(":/icons/" + id + ".svg"), T(title)));

    auto* summary = new QLabel; summary->setAlignment(Qt::AlignCenter);
    auto* themeButton = new QPushButton(T("app.switch_light_dark_mode"));
    auto* list = new QTreeWidget; list->setHeaderLabels({T("app.program"), T("app.publisher"), T("app.version"), T("app.size"), T("app.installed_on")});
    list->setIconSize({32, 32}); list->setRootIsDecorated(false); list->setSortingEnabled(true); list->setColumnWidth(0, 340);
    auto* search = new QLineEdit; search->setPlaceholderText(T("app.search_by_program_name"));
    auto* remove = new QPushButton(T("app.uninstall_selected")); auto* modify = new QPushButton(T("app.modify_installation")); auto* refresh = new QPushButton(T("app.refresh_list"));

    auto* language = new QComboBox; language->addItems({"العربية", "English", "Español", "日本語", "Français"});
    auto* languageLabel = new QLabel; auto* about = new QLabel; about->setAlignment(Qt::AlignCenter);
    QList<QLabel*> soon;
    QList<std::function<void()>> translators;
    QList<Program> all;
    auto load = [&] {
        all = scan(); list->clear(); list->setSortingEnabled(false); qulonglong kb = 0;
        for (int i = 0; i < all.size(); ++i) {
            auto& p = all[i]; kb += p.kb;
            auto* it = new QTreeWidgetItem(list, {p.name, p.publisher, p.version,
                p.kb ? QLocale().formattedDataSize(qint64(p.kb) * 1024) : T("app.unknown"), p.date});
            it->setIcon(0, realIcon(p)); it->setData(0, Qt::UserRole, i); it->setCheckState(0, Qt::Unchecked);
        }
        list->setSortingEnabled(true); list->sortByColumn(0, Qt::AscendingOrder);
        summary->setText(QString(T("app.installed_programs_recorded_size_2")).arg(all.size()).arg(QLocale().formattedDataSize(qint64(kb) * 1024)));
    };

    for (int i = 0; i < sections.size(); ++i) {
        auto* page = new QWidget; auto* v = new QVBoxLayout(page);
        if (i == 0) { v->addWidget(summary); translators << statusPanel(page, v) << overviewPage(page, v, nav); }
        else if (i == 1) {
            auto* h = new QHBoxLayout; h->addWidget(remove); h->addWidget(modify); h->addStretch(); h->addWidget(refresh);
            v->addWidget(search); v->addWidget(list); v->addLayout(h);
        } else if (i == 9) { v->addWidget(languageLabel); v->addWidget(language); v->addWidget(themeButton);
            translators << settingsPage(page, v, [&] { dark = prefs().value("dark", true).toBool(); app.setStyleSheet(style(dark)); }); v->addStretch(); }
        else if (i == 10) translators << aboutPage(page, v);
        else if (i == 11) translators << helpPage(page, v);
        else if (i == 2) translators << appsPage(page, v);
        else if (i == 3) translators << extensionsPage(page, v);
        else if (i == 6) translators << registryPage(page, v);
        else if (i == 7) translators << privacyPage(page, v);
        else if (i == 8) translators << toolsPage(page, v);
        else if (i == 4) translators << startupPage(page, v);
        else if (i == 5) translators << junkPage(page, v);
        else { auto* l = new QLabel; soon << l; v->addWidget(l, 0, Qt::AlignCenter); }
        pages->addWidget(page);
    }
    QObject::connect(nav, &QListWidget::currentRowChanged, pages, &QStackedWidget::setCurrentIndex);
    QObject::connect(themeButton, &QPushButton::clicked, [&] { dark = !dark; cfg.setValue("dark", dark); app.setStyleSheet(style(dark)); });
    QObject::connect(search, &QLineEdit::textChanged, [&](const QString& t) {
        for (int i = 0; i < list->topLevelItemCount(); ++i) list->topLevelItem(i)->setHidden(!list->topLevelItem(i)->text(0).contains(t, Qt::CaseInsensitive));
    });
    QObject::connect(refresh, &QPushButton::clicked, load);
    QObject::connect(modify, &QPushButton::clicked, [&] {
        auto* it = list->currentItem(); if (!it) return;
        const QString cmd = all[it->data(0, Qt::UserRole).toInt()].modify;
        if (cmd.isEmpty() || !run(cmd)) QMessageBox::information(&win, T("app.modify_installation"), T("app.this_program_has_no_working"));
    });
    QObject::connect(remove, &QPushButton::clicked, [&] {
        QList<Program> chosen;
        for (int i = 0; i < list->topLevelItemCount(); ++i)
            if (auto* it = list->topLevelItem(i); it->checkState(0) == Qt::Checked) chosen << all[it->data(0, Qt::UserRole).toInt()];
        if (chosen.isEmpty()) { QMessageBox::information(&win, T("app.uninstall"), T("app.check_at_least_one_program")); return; }
        QStringList names; for (auto& p : chosen) names << p.name;
        if (QMessageBox::question(&win, T("app.confirm_uninstall"), T("app.these_will_be_uninstalled") + names.join('\n')) != QMessageBox::Yes) return;
        if (prefs().value("restorePoint", true).toBool() && (!IsUserAnAdmin() || !restorePoint()))
            if (QMessageBox::question(&win, T("app.restore_point"), T("app.no_restore_point_was_created")) != QMessageBox::Yes) return;
        win.setEnabled(false);
        for (auto& p : chosen) {
            if (p.uninstall.isEmpty() || !run(p.uninstall)) { QMessageBox::warning(&win, p.name, T("app.could_not_start_the_uninstaller")); continue; }
            QMessageBox::information(&win, p.name, T("app.when_the_uninstaller_finishes_press"));
            if (stillInstalled(p)) { QMessageBox::warning(&win, p.name, T("app.the_program_is_still_registered")); continue; }
            addLog(p.name, "uninstalled");
            win.setEnabled(true); if (prefs().value("leftovers", true).toBool()) deepClean(&win, p, all, false);
            win.setEnabled(false);
        }
        win.setEnabled(true); load();
    });

    auto* details = new QLabel; details->setWordWrap(true); details->setFixedWidth(240); details->setAlignment(Qt::AlignTop);
    details->setTextFormat(Qt::PlainText);
    QObject::connect(list, &QTreeWidget::currentItemChanged, [&](QTreeWidgetItem* it) {
        if (!it) { details->clear(); return; }
        const Program& p = all[it->data(0, Qt::UserRole).toInt()];
        const bool broken = p.uninstall.isEmpty() || (!p.uninstall.startsWith("msiexec", Qt::CaseInsensitive) && !QFileInfo::exists(split(p.uninstall).first));
        details->setText(QStringList{p.name, p.publisher, p.version, it->text(3), p.date, p.location,
            broken ? T("app.uninstaller_is_missing_or_invalid") : QString()}.join("\n\n"));
    });
    auto* force = new QPushButton; auto* history = new QPushButton; auto* admin = new QPushButton;
    admin->setVisible(!IsUserAnAdmin());
    auto* orphans = new QPushButton;
    QObject::connect(orphans, &QPushButton::clicked, [&] {
        win.setEnabled(false); qApp->setOverrideCursor(Qt::WaitCursor);
        const auto found = orphanScan();
        qApp->restoreOverrideCursor(); win.setEnabled(true);
        review(&win, T("leftovers.old"), found);
    });
    auto* extra = new QHBoxLayout; extra->addWidget(orphans); extra->addWidget(force); extra->addWidget(history); extra->addWidget(admin); extra->addStretch();
    auto* uv = static_cast<QVBoxLayout*>(pages->widget(1)->layout()); uv->addLayout(extra);
    auto* middle = new QHBoxLayout; uv->removeWidget(list); middle->addWidget(list, 1); middle->addWidget(details); uv->insertLayout(1, middle, 1);
    QObject::connect(history, &QPushButton::clicked, [&] { showHistory(&win); });
    QObject::connect(admin, &QPushButton::clicked, [&] {
        const QString exe = QDir::toNativeSeparators(app.applicationFilePath());
        if (INT_PTR(ShellExecuteW(nullptr, L"runas", (LPCWSTR)exe.utf16(), nullptr, nullptr, SW_SHOWNORMAL)) > 32) app.quit();
    });
    QObject::connect(force, &QPushButton::clicked, [&] {
        auto* it = list->currentItem(); if (!it) return;
        const Program p = all[it->data(0, Qt::UserRole).toInt()];
        if (QMessageBox::warning(&win, p.name, T("app.forced_removal_skips_the_program"), QMessageBox::Ok | QMessageBox::Cancel) != QMessageBox::Ok) return;
        deepClean(&win, p, all, true); load();
    });

    QTranslator qtText;
    auto retranslate = [&](int n) {
        const QStringList codes{"ar", "en", "es", "ja", "fr"};
        lang = n;
        QLocale::setDefault(QLocale(codes[n]));
        app.removeTranslator(&qtText);
        if (qtText.load("qt_" + codes[n], app.applicationDirPath() + "/translations")) app.installTranslator(&qtText);
        app.setLayoutDirection(n == 0 ? Qt::RightToLeft : Qt::LeftToRight);
        for (int i = 0; i < sections.size(); ++i) nav->item(i)->setText(T(sections[i].second));
        list->setHeaderLabels({T("app.program"), T("app.publisher"), T("app.version"), T("app.size"), T("app.installed_on")});
        search->setPlaceholderText(T("app.search_by_program_name"));
        remove->setText(T("app.uninstall_selected")); modify->setText(T("app.modify_installation")); refresh->setText(T("app.refresh_list"));
        themeButton->setText(T("app.switch_light_dark_mode")); languageLabel->setText(T("app.language"));
        orphans->setText(T("leftovers.old"));
        force->setText(T("app.force_remove")); history->setText(T("app.history_and_backups")); admin->setText(T("app.run_as_administrator"));
        for (auto& f : translators) f();
        for (auto* l : soon) l->setText(T("app.this_section_is_coming_in"));
        load();
    };
    int start = QStringList{"ar", "en", "es", "ja", "fr"}.indexOf(cfg.value("userLanguage", QLocale::system().uiLanguages().value(0).left(2)).toString());
    if (start < 0) start = 1;
    language->setCurrentIndex(start);
    QObject::connect(language, &QComboBox::currentIndexChanged, [&](int n) {
        cfg.setValue("userLanguage", QStringList{"ar", "en", "es", "ja", "fr"}[n]); // يُحفظ فقط إذا اختار المستخدم بنفسه
        retranslate(n);
    });

    auto* layout = new QHBoxLayout(&win); layout->addWidget(nav); layout->addWidget(pages, 1);
    nav->setCurrentRow(1); retranslate(start); win.show();
    return app.exec();
}

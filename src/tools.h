#pragma once
#include <functional>
struct Startup { QString name, command, approved, file; HKEY root; int bits; bool on; };
static const QString CV = "Software\\Microsoft\\Windows\\CurrentVersion\\";

static QString company(const QString& exe) {
    const std::wstring f = QDir::toNativeSeparators(exe).toStdWString();
    DWORD n = GetFileVersionInfoSizeW(f.c_str(), nullptr); if (!n) return {};
    QByteArray b(n, 0); WORD* tr; wchar_t* v; UINT len;
    if (!GetFileVersionInfoW(f.c_str(), 0, n, b.data()) || !VerQueryValueW(b.data(), L"\\VarFileInfo\\Translation", (void**)&tr, &len) || len < 4) return {};
    const QString q = QString::asprintf("\\StringFileInfo\\%04x%04x\\CompanyName", tr[0], tr[1]);
    if (!VerQueryValueW(b.data(), (LPCWSTR)q.utf16(), (void**)&v, &len) || !len) return {};
    return QString::fromWCharArray(v);
}
static bool approvedState(HKEY root, const QString& key, const QString& name) {
    BYTE b[12]; DWORD n = sizeof(b);
    if (RegGetValueW(root, (LPCWSTR)key.utf16(), (LPCWSTR)name.utf16(), RRF_RT_REG_BINARY, nullptr, b, &n) != ERROR_SUCCESS) return true;
    return !(b[0] & 1);
}
static QList<Startup> startupItems() {
    QList<Startup> out;
    const std::tuple<HKEY, QString, int, QString> keys[] = {{HKEY_CURRENT_USER, "HKEY_CURRENT_USER", 64, "Run"},
        {HKEY_LOCAL_MACHINE, "HKEY_LOCAL_MACHINE", 64, "Run"}, {HKEY_LOCAL_MACHINE, "HKEY_LOCAL_MACHINE", 32, "Run32"}};
    for (auto& [root, hive, bits, ap] : keys) {
        QSettings r(hive + "\\" + CV + "Run", bits == 64 ? QSettings::Registry64Format : QSettings::Registry32Format);
        const QString approved = CV + "Explorer\\StartupApproved\\" + ap;
        for (auto& n : r.childKeys()) out << Startup{n, r.value(n).toString(), approved, {}, root, bits, approvedState(root, approved, n)};
    }
    const std::pair<HKEY, QString> folders[] = {{HKEY_CURRENT_USER, qEnvironmentVariable("APPDATA")}, {HKEY_LOCAL_MACHINE, qEnvironmentVariable("ProgramData")}};
    for (auto& [root, base] : folders) {
        const QString approved = CV + "Explorer\\StartupApproved\\StartupFolder";
        for (auto& f : QDir(base + "/Microsoft/Windows/Start Menu/Programs/Startup").entryInfoList(QDir::Files))
            if (f.fileName().compare("desktop.ini", Qt::CaseInsensitive))
                out << Startup{f.fileName(), f.isShortcut() ? f.symLinkTarget() : f.filePath(), approved, f.filePath(), root, 64, approvedState(root, approved, f.fileName())};
    }
    return out;
}
static std::function<void()> startupPage(QWidget* page, QVBoxLayout* v) {
    auto* list = new QTreeWidget; list->setRootIsDecorated(false);
    auto* toggle = new QPushButton; auto* remove = new QPushButton; auto* refresh = new QPushButton;
    auto* h = new QHBoxLayout; h->addWidget(toggle); h->addWidget(remove); h->addStretch(); h->addWidget(refresh);
    v->addWidget(list); v->addLayout(h);
    auto items = std::make_shared<QList<Startup>>();
    auto load = [=] {
        *items = startupItems(); list->clear();
        for (auto& s : *items) {
            wchar_t x[4096]; ExpandEnvironmentStringsW((LPCWSTR)s.command.utf16(), x, 4096);
            const QString exe = split(QString::fromWCharArray(x)).first;
            const bool missing = QDir::isAbsolutePath(exe) && !QFileInfo::exists(exe);
            new QTreeWidgetItem(list, {s.name, company(exe), s.command, missing ? T("system.path_not_found") : s.on ? T("system.enabled") : T("system.disabled")});
        }
        for (int c : {0, 1, 3}) list->resizeColumnToContents(c);
    };
    auto current = [=] { return list->indexOfTopLevelItem(list->currentItem()); };
    QObject::connect(toggle, &QPushButton::clicked, [=] {
        int i = current(); if (i < 0) return;
        const Startup s = items->at(i);
        BYTE b[12] = {BYTE(s.on ? 3 : 2)}; // نفس آلية مدير المهام، ويمكن التراجع عنها
        if (RegSetKeyValueW(s.root, (LPCWSTR)s.approved.utf16(), (LPCWSTR)s.name.utf16(), REG_BINARY, b, sizeof(b)) != ERROR_SUCCESS)
            QMessageBox::warning(page, s.name, T("system.failed_try_running_as_administrator"));
        else addLog(s.name, s.on ? "startup disabled" : "startup enabled");
        load();
    });
    QObject::connect(remove, &QPushButton::clicked, [=] {
        int i = current(); if (i < 0) return;
        const Startup s = items->at(i);
        if (QMessageBox::question(page, s.name, T("system.remove_this_startup_item_a")) != QMessageBox::Yes) return;
        const QString backup = dataDir() + "/Backups/startup_" + QDateTime::currentDateTime().toString("yyyyMMdd_HHmmss_zzz");
        QDir().mkpath(backup);
        bool ok;
        if (!s.file.isEmpty()) ok = QDir().rename(s.file, backup + "/" + s.name);
        else {
            const QString key = QString(s.root == HKEY_CURRENT_USER ? "HKCU\\" : "HKLM\\") + CV + "Run";
            const QString view = s.bits == 32 ? "/reg:32" : "/reg:64";
            ok = cmd("reg.exe", {"export", key, backup + "/run.reg", "/y", view}) && cmd("reg.exe", {"delete", key, "/v", s.name, "/f", view});
        }
        if (ok) addLog(s.name, "startup removed: " + s.command);
        else QMessageBox::warning(page, s.name, T("system.failed_try_running_as_administrator"));
        load();
    });
    QObject::connect(refresh, &QPushButton::clicked, load);
    return [=] {
        list->setHeaderLabels({T("app.program"), T("app.publisher"), T("system.path"), T("system.status")});
        toggle->setText(T("system.enable_disable")); remove->setText(T("app.uninstall_selected")); refresh->setText(T("app.refresh_list"));
        load();
    };
}
// يمر على الملفات القديمة (أكثر من يوم) دون تتبع الروابط أو نقاط الوصل
static qint64 sweep(const QString& dir, bool erase) {
    qint64 total = 0; int n = 0;
    QFileInfo top(dir); if (!top.isDir() || top.isSymLink() || top.isJunction()) return 0;
    for (auto& f : QDir(dir).entryInfoList(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot)) {
        if (f.isSymLink() || f.isJunction()) continue;
        if (++n % 100 == 0) qApp->processEvents(QEventLoop::ExcludeUserInputEvents);
        if (f.isDir()) { total += sweep(f.filePath(), erase); if (erase) QDir().rmdir(f.filePath()); }
        else if (f.lastModified().daysTo(QDateTime::currentDateTime()) >= 1) {
            const qint64 size = f.size();
            if (!erase || QFile::remove(f.filePath())) total += size;
        }
    }
    return total;
}
static std::function<void()> junkPage(QWidget* page, QVBoxLayout* v) {
    const QString local = qEnvironmentVariable("LOCALAPPDATA"), win = qEnvironmentVariable("SystemRoot");
    QStringList browser;
    for (auto base : {"/Google/Chrome/User Data", "/Microsoft/Edge/User Data"})
        for (auto& p : QDir(local + base).entryList({"Default", "Profile *"}, QDir::Dirs))
            for (auto c : {"/Cache", "/Code Cache", "/GPUCache"}) browser << local + base + "/" + p + c;
    for (auto& p : QDir(local + "/Mozilla/Firefox/Profiles").entryList(QDir::Dirs | QDir::NoDotAndDotDot))
        browser << local + "/Mozilla/Firefox/Profiles/" + p + "/cache2";
    const QList<std::pair<QString, QStringList>> groups{{"system.user_temporary_files", {QDir::tempPath()}}, {"system.windows_temporary_files", {win + "/Temp"}},
        {"system.browser_cache", browser}, {"system.windows_update_downloads", {win + "/SoftwareDistribution/Download"}},
        {"system.crash_reports", {local + "/CrashDumps", local + "/Microsoft/Windows/WER"}}, {"system.recycle_bin", {}}};
    auto* list = new QListWidget; auto* scanButton = new QPushButton; auto* clean = new QPushButton;
    auto* h = new QHBoxLayout; h->addWidget(scanButton); h->addWidget(clean); h->addStretch();
    v->addWidget(list); v->addLayout(h);
    for (int i = 0; i < groups.size(); ++i) (new QListWidgetItem(list))->setCheckState(i < 3 ? Qt::Checked : Qt::Unchecked);
    auto measure = [=](int i) {
        if (groups[i].second.isEmpty() && i == groups.size() - 1) {
            SHQUERYRBINFO r{sizeof(r)}; return SHQueryRecycleBinW(nullptr, &r) == S_OK ? qint64(r.i64Size) : qint64(0);
        }
        qint64 s = 0; for (auto& d : groups[i].second) s += sweep(d, false); return s;
    };
    auto show = [=] {
        page->setEnabled(false);
        for (int i = 0; i < groups.size(); ++i) list->item(i)->setText(T(groups[i].first) + "  —  " + QLocale().formattedDataSize(measure(i)));
        page->setEnabled(true);
    };
    QObject::connect(scanButton, &QPushButton::clicked, show);
    QObject::connect(clean, &QPushButton::clicked, [=] {
        if (QMessageBox::question(page, T("app.junk_cleaner"), T("system.selected_items_will_be_permanently")) != QMessageBox::Yes) return;
        page->setEnabled(false); qint64 freed = 0;
        for (int i = 0; i < groups.size(); ++i) {
            if (list->item(i)->checkState() != Qt::Checked) continue;
            if (i == groups.size() - 1) { const qint64 s = measure(i); if (SHEmptyRecycleBinW(nullptr, nullptr, SHERB_NOCONFIRMATION) == S_OK) freed += s; }
            else for (auto& d : groups[i].second) freed += sweep(d, true);
        }
        addLog("Junk", "freed " + QString::number(freed));
        show();
        QMessageBox::information(page, T("app.junk_cleaner"), T("system.space_freed").arg(QLocale().formattedDataSize(freed)));
    });
    return [=] {
        for (int i = 0; i < groups.size(); ++i) list->item(i)->setText(T(groups[i].first));
        scanButton->setText(T("system.scan_size")); clean->setText(T("system.clean_selected"));
    };
}

#pragma once
#include <tlhelp32.h>
#include <psapi.h>
static QString bytes(qint64 n) { return QLocale().formattedDataSize(n); }
static qint64 walk(const QString& dir, QList<std::pair<qint64, QString>>& big) {
    qint64 total = 0; static int n = 0;
    for (auto& f : QDir(dir).entryInfoList(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot)) {
        if (f.isSymLink() || f.isJunction()) continue;
        if (++n % 200 == 0) qApp->processEvents(QEventLoop::ExcludeUserInputEvents);
        if (f.isDir()) total += walk(f.filePath(), big);
        else { total += f.size(); if (f.size() > 100'000'000) big << std::pair{f.size(), f.filePath()}; }
    }
    return total;
}
// يرفض جذور الأقراص ومجلدات النظام والبرامج والمجلدات الأساسية للمستخدم
static bool canShred(const QString& path) {
    const QFileInfo f(path); const QString p = f.canonicalFilePath().toLower();
    if (p.size() < 4 || f.isSymLink() || f.isJunction()) return false;
    for (auto v : {"SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "APPDATA", "LOCALAPPDATA", "USERPROFILE"}) {
        const QString r = QDir::fromNativeSeparators(qEnvironmentVariable(v)).toLower();
        if (r.isEmpty()) continue;
        if ((r + "/").startsWith(p + "/")) return false;
        if (QString(v) != "USERPROFILE" && !(QString(v) == "LOCALAPPDATA" && p.startsWith(r + "/temp/")) && p.startsWith(r + "/")) return false;
    }
    return true;
}
static bool shred(const QString& path) {
    const QFileInfo info(path);
    if (info.isSymLink() || info.isJunction()) return false;
    if (info.isDir()) {
        bool ok = true;
        for (auto& c : QDir(path).entryInfoList(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot)) ok = shred(c.filePath()) && ok;
        return QDir().rmdir(path) && ok;
    }
    { QFile f(path); if (!f.open(QIODevice::ReadWrite)) return false;
      QByteArray block(1 << 20, 0);
      for (qint64 left = f.size(); left > 0; left -= block.size()) {
          QRandomGenerator::system()->fillRange(reinterpret_cast<quint32*>(block.data()), block.size() / 4);
          if (f.write(block.constData(), qMin<qint64>(left, block.size())) < 0) return false;
          qApp->processEvents(QEventLoop::ExcludeUserInputEvents);
      }
      if (!f.flush()) return false; }
    HANDLE h = CreateFileW((LPCWSTR)QDir::toNativeSeparators(path).utf16(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const bool flushed = FlushFileBuffers(h); CloseHandle(h);
    if (!flushed) return false;
    return QFile::remove(path);
}
static std::function<void()> toolsPage(QWidget* page, QVBoxLayout* v) {
    auto* tabs = new QTabWidget; v->addWidget(tabs);
    auto tab = [=](QTreeWidget*& list, std::initializer_list<QPushButton**> buttons) {
        auto* w = new QWidget; auto* l = new QVBoxLayout(w); list = new QTreeWidget; list->setRootIsDecorated(false); l->addWidget(list);
        auto* h = new QHBoxLayout; for (auto b : buttons) { *b = new QPushButton; h->addWidget(*b); } h->addStretch(); l->addLayout(h); tabs->addTab(w, QString());
    };
    QTreeWidget *disk, *files, *menu, *procs; QPushButton *choose, *addFile, *addDir, *wipe, *loadMenu, *toggle, *kill;
    tab(disk, {&choose}); tab(files, {&addFile, &addDir, &wipe}); tab(menu, {&loadMenu, &toggle}); tab(procs, {&kill});

    QObject::connect(choose, &QPushButton::clicked, [=] {
        const QString root = QFileDialog::getExistingDirectory(page, {}, QDir::homePath()); if (root.isEmpty()) return;
        page->setEnabled(false); disk->clear(); QList<std::pair<qint64, QString>> big, rows;
        for (auto& f : QDir(root).entryInfoList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot)) {
            if (f.isSymLink() || f.isJunction()) continue;
            rows << std::pair{f.isDir() ? walk(f.filePath(), big) : f.size(), f.filePath()};
        }
        auto desc = [](auto& a, auto& b) { return a.first > b.first; };
        std::sort(rows.begin(), rows.end(), desc); std::sort(big.begin(), big.end(), desc);
        const QStorageInfo s(root);
        new QTreeWidgetItem(disk, {T("tools.used_space"), bytes(s.bytesTotal() - s.bytesFree())});
        new QTreeWidgetItem(disk, {T("tools.free_space"), bytes(s.bytesAvailable())});
        for (auto& [size, path] : rows) new QTreeWidgetItem(disk, {path, bytes(size)});
        new QTreeWidgetItem(disk, {T("tools.large_files"), "> 100 MB"});
        for (auto& [size, path] : big.mid(0, 100)) new QTreeWidgetItem(disk, {path, bytes(size)});
        disk->setColumnWidth(0, 560); page->setEnabled(true);
    });
    auto add = [=](const QString& p) {
        if (p.isEmpty()) return;
        if (canShred(p)) new QTreeWidgetItem(files, {p});
        else QMessageBox::warning(page, p, T("tools.this_path_is_protected"));
    };
    QObject::connect(addFile, &QPushButton::clicked, [=] { for (auto& p : QFileDialog::getOpenFileNames(page)) add(p); });
    QObject::connect(addDir, &QPushButton::clicked, [=] { add(QFileDialog::getExistingDirectory(page)); });
    QObject::connect(wipe, &QPushButton::clicked, [=] {
        if (!files->topLevelItemCount() || QMessageBox::warning(page, T("tools.file_shredder"), T("tools.permanent_no_recovery_full_erasure"), QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes) return;
        page->setEnabled(false);
        for (int i = 0; i < files->topLevelItemCount(); ++i) {
            auto* it = files->topLevelItem(i); const QString p = it->text(0);
            it->setText(1, canShred(p) && shred(p) ? T("tools.deleted") : T("tools.failed"));
            addLog("Shredder", p + " : " + it->text(1));
        }
        page->setEnabled(true);
    });
    const QString blocked = "HKEY_CURRENT_USER\\" + CV + "Shell Extensions\\Blocked";
    auto menus = [=] {
        menu->clear(); QSettings b(blocked, QSettings::NativeFormat); QSet<QString> seen;
        for (auto where : {"*", "Directory", "Folder", "Directory\\Background", "AllFilesystemObjects"}) {
            QSettings s(QString("HKEY_CLASSES_ROOT\\") + where + "\\shellex\\ContextMenuHandlers", QSettings::NativeFormat);
            for (auto& g : s.childGroups()) {
                QString id = s.value(g + "/.").toString(); if (!id.startsWith('{')) id = g;
                if (!id.startsWith('{') || seen.contains(id)) continue;
                seen << id;
                new QTreeWidgetItem(menu, {g, b.contains(id) ? T("system.disabled") : T("system.enabled"), id});
            }
        }
        menu->setColumnWidth(0, 300);
    };
    QObject::connect(loadMenu, &QPushButton::clicked, menus);
    QObject::connect(toggle, &QPushButton::clicked, [=] {
        auto* it = menu->currentItem(); if (!it) return;
        QSettings b(blocked, QSettings::NativeFormat); const QString id = it->text(2);
        const bool was = b.contains(id); was ? b.remove(id) : b.setValue(id, it->text(0));
        addLog(it->text(0), was ? "menu enabled" : "menu disabled");
        QMessageBox::information(page, it->text(0), T("tools.takes_effect_after_restarting_explorer"));
        menus();
    });
    auto last = std::make_shared<QHash<DWORD, quint64>>();
    auto clock = std::make_shared<QElapsedTimer>(); clock->start();
    auto refresh = [=] {
        const DWORD selected = procs->currentItem() ? procs->currentItem()->data(1, Qt::DisplayRole).toUInt() : 0;
        const double span = qMax<qint64>(clock->restart(), 1) * 10000.0 * QThread::idealThreadCount();
        procs->setSortingEnabled(false); procs->clear(); QTreeWidgetItem* keep = nullptr;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32W e{sizeof(e)};
        for (BOOL more = Process32FirstW(snap, &e); more; more = Process32NextW(snap, &e)) {
            auto* it = new QTreeWidgetItem(procs, {QString::fromWCharArray(e.szExeFile)});
            it->setData(1, Qt::DisplayRole, uint(e.th32ProcessID));
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, e.th32ProcessID);
            if (h) {
                PROCESS_MEMORY_COUNTERS m{}; if (GetProcessMemoryInfo(h, &m, sizeof(m))) it->setData(2, Qt::DisplayRole, qRound(m.WorkingSetSize / 104857.6) / 10.0);
                FILETIME c, x, k, u; if (GetProcessTimes(h, &c, &x, &k, &u)) {
                    const quint64 t = (quint64(k.dwHighDateTime) << 32 | k.dwLowDateTime) + (quint64(u.dwHighDateTime) << 32 | u.dwLowDateTime);
                    if (last->contains(e.th32ProcessID) && t >= last->value(e.th32ProcessID)) it->setData(3, Qt::DisplayRole, qRound((t - last->value(e.th32ProcessID)) * 1000 / span) / 10.0);
                    last->insert(e.th32ProcessID, t);
                }
                wchar_t path[MAX_PATH]; DWORD len = MAX_PATH; if (QueryFullProcessImageNameW(h, 0, path, &len)) it->setText(4, QString::fromWCharArray(path, len));
                CloseHandle(h);
            }
            if (selected && e.th32ProcessID == selected) keep = it;
        }
        CloseHandle(snap); procs->setSortingEnabled(true); if (keep) procs->setCurrentItem(keep);
    };
    procs->sortByColumn(2, Qt::DescendingOrder);
    auto* timer = new QTimer(page); QObject::connect(timer, &QTimer::timeout, [=] { if (procs->isVisible()) refresh(); }); timer->start(3000);
    QObject::connect(kill, &QPushButton::clicked, [=] {
        auto* it = procs->currentItem(); if (!it) return;
        const QString name = it->text(0); const DWORD pid = it->data(1, Qt::DisplayRole).toUInt();
        static const QStringList critical{"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "dwm.exe"};
        if (pid <= 4 || pid == GetCurrentProcessId() || critical.contains(name.toLower())) { QMessageBox::warning(page, name, T("tools.essential_process_cannot_be_ended")); return; }
        if (QMessageBox::question(page, name, T("tools.end_this_process_unsaved_data")) != QMessageBox::Yes) return;
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (!h || !TerminateProcess(h, 1)) QMessageBox::warning(page, name, T("system.failed_try_running_as_administrator"));
        if (h) CloseHandle(h);
        refresh();
    });
    return [=] {
        const QStringList titles{T("tools.disk_analyzer"), T("tools.file_shredder"), T("tools.context_menu"), T("tools.process_manager")};
        for (int i = 0; i < 4; ++i) tabs->setTabText(i, titles[i]);
        disk->setHeaderLabels({T("system.path"), T("app.size")}); files->setHeaderLabels({T("system.path"), T("system.status")}); files->setColumnWidth(0, 560);
        menu->setHeaderLabels({T("app.program"), T("system.status"), "CLSID"}); procs->setHeaderLabels({T("app.program"), "PID", "MB", "CPU %", T("system.path")});
        choose->setText(T("tools.choose_folder")); addFile->setText(T("tools.add_files")); addDir->setText(T("tools.add_folder")); wipe->setText(T("tools.shred"));
        loadMenu->setText(T("app.refresh_list")); toggle->setText(T("system.enable_disable")); kill->setText(T("tools.end_process"));
    };
}

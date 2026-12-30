#pragma once
// لا نعتبر المسار مفقوداً إلا على قرص ثابت موجود
static bool gone(QString path) {
    path = QDir::fromNativeSeparators(path.remove('"'));
    if (path.size() < 4 || path[1] != ':' || path.contains('%')) return false;
    const QString drive = path.left(2) + "\\";
    return GetDriveTypeW((LPCWSTR)drive.utf16()) == DRIVE_FIXED && !QFileInfo::exists(path);
}
struct Issue { QString key, value, reason; int bits; bool medium; };
static QList<Issue> registryScan() {
    QList<Issue> out;
    for (auto& p : scan()) {
        const QString exe = split(p.uninstall).first;
        if (!p.location.isEmpty() && gone(p.location) && gone(exe))
            out << Issue{QString(p.root == HKEY_CURRENT_USER ? "HKEY_CURRENT_USER\\" : "HKEY_LOCAL_MACHINE\\") + p.key, {}, T("privacy.program_files_are_gone"), p.view == KEY_WOW64_32KEY ? 32 : 64, true};
    }
    for (const QString hive : {"HKEY_CURRENT_USER", "HKEY_LOCAL_MACHINE"}) {
        const QString base = hive + "\\" + CV + "App Paths";
        QSettings s(base, QSettings::Registry64Format);
        for (auto& g : s.childGroups())
            if (gone(s.value(g + "/.").toString())) out << Issue{base + "\\" + g, {}, T("system.path_not_found"), 64, false};
    }
    const QString mui = "HKEY_CURRENT_USER\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache";
    QSettings m(mui, QSettings::NativeFormat);
    for (auto k : m.childKeys()) {
        QString native = QString(k).replace('/', '\\'); const int dot = native.lastIndexOf(".exe.", -1, Qt::CaseInsensitive);
        if (dot > 0 && gone(native.left(dot + 4))) out << Issue{mui, native, T("system.path_not_found"), 64, false};
    }
    return out;
}
static std::function<void()> registryPage(QWidget* page, QVBoxLayout* v) {
    auto* list = new QTreeWidget; list->setRootIsDecorated(false);
    auto* check = new QPushButton; auto* fix = new QPushButton; auto* restore = new QPushButton;
    auto* h = new QHBoxLayout; for (auto* b : {check, fix, restore}) h->addWidget(b); h->addStretch(); v->addWidget(list); v->addLayout(h);
    auto issues = std::make_shared<QList<Issue>>();
    auto load = [=] {
        *issues = registryScan(); list->clear();
        for (auto& i : *issues) {
            auto* it = new QTreeWidgetItem(list, {i.value.isEmpty() ? i.key : i.value, i.reason, i.medium ? T("privacy.medium") : T("privacy.low")});
            it->setCheckState(0, Qt::Unchecked); it->setToolTip(0, i.key + "\n" + i.value);
        }
        list->setColumnWidth(0, 480);
    };
    QObject::connect(check, &QPushButton::clicked, load);
    QObject::connect(fix, &QPushButton::clicked, [=] {
        if (QMessageBox::question(page, T("app.registry_cleaner"), T("privacy.fix_selected_items_a_backup")) != QMessageBox::Yes) return;
        const QString backup = dataDir() + "/Backups/registry_" + QDateTime::currentDateTime().toString("yyyyMMdd_HHmmss_zzz");
        QDir().mkpath(backup); int ok = 0, failed = 0;
        for (int n = 0; n < issues->size(); ++n) {
            if (list->topLevelItem(n)->checkState(0) != Qt::Checked) continue;
            const Issue& i = issues->at(n); const QString view = i.bits == 32 ? "/reg:32" : "/reg:64";
            QStringList del{"delete", i.key, "/f", view}; if (!i.value.isEmpty()) del << "/v" << i.value;
            const bool done = cmd("reg.exe", {"export", i.key, backup + "/" + QString::number(n) + ".reg", "/y", view}) && cmd("reg.exe", del);
            done ? ++ok : ++failed; addLog("Registry", QString(done ? "removed " : "FAILED ") + i.key + " " + i.value);
        }
        QMessageBox::information(page, T("app.registry_cleaner"), T("leftovers.done_failed_2_backup_3").arg(ok).arg(failed).arg(backup));
        load();
    });
    QObject::connect(restore, &QPushButton::clicked, [=] {
        for (auto& f : QFileDialog::getOpenFileNames(page, T("privacy.restore_backup"), dataDir() + "/Backups", "*.reg")) {
            const bool done = cmd("reg.exe", {"import", QDir::toNativeSeparators(f)});
            QMessageBox::information(page, QFileInfo(f).fileName(), done ? T("privacy.restored") : T("system.failed_try_running_as_administrator"));
        }
    });
    return [=] {
        list->setHeaderLabels({T("system.path"), T("system.status"), T("privacy.risk")});
        check->setText(T("privacy.scan_registry")); fix->setText(T("privacy.fix_selected")); restore->setText(T("privacy.restore_backup"));
        list->clear();
    };
}
static bool sql(const QString& file, const QStringList& statements) {
    bool ok = false;
    { auto db = QSqlDatabase::addDatabase("QSQLITE", "clean"); db.setDatabaseName(file);
      if (db.open()) { QSqlQuery q(db); ok = db.transaction();
          for (auto& s : statements) ok = ok && q.exec(s);
          ok = ok ? db.commit() : (db.rollback(), false);
          if (ok) q.exec("VACUUM"); } }
    QSqlDatabase::removeDatabase("clean");
    return ok;
}
struct Trace { const char* title; QString browser, file; QStringList statements; }; // بدون أوامر = حذف الملف
static std::function<void()> privacyPage(QWidget* page, QVBoxLayout* v) {
    auto traces = std::make_shared<QList<Trace>>();
    const QString local = qEnvironmentVariable("LOCALAPPDATA"), roam = qEnvironmentVariable("APPDATA");
    const std::pair<QString, QString> chromium[] = {{"Chrome", local + "/Google/Chrome/User Data"}, {"Edge", local + "/Microsoft/Edge/User Data"}};
    for (auto& [name, base] : chromium)
        for (auto& p : QDir(base).entryList({"Default", "Profile *"}, QDir::Dirs)) {
            const QString d = base + "/" + p + "/", label = name + " / " + p;
            *traces << Trace{"privacy.browsing_history", label, d + "History", {"DELETE FROM visits", "DELETE FROM keyword_search_terms", "DELETE FROM urls"}}
                    << Trace{"privacy.download_history", label, d + "History", {"DELETE FROM downloads_url_chains", "DELETE FROM downloads"}}
                    << Trace{"privacy.cookies", label, d + "Network/Cookies", {}};
        }
    for (auto& p : QDir(roam + "/Mozilla/Firefox/Profiles").entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        const QString d = roam + "/Mozilla/Firefox/Profiles/" + p + "/";
        *traces << Trace{"privacy.browsing_history", "Firefox / " + p, d + "places.sqlite", {"DELETE FROM moz_historyvisits", "DELETE FROM moz_inputhistory",
                        "DELETE FROM moz_places WHERE id NOT IN (SELECT fk FROM moz_bookmarks WHERE fk IS NOT NULL)"}}
                << Trace{"privacy.cookies", "Firefox / " + p, d + "cookies.sqlite", {}};
    }
    const QString recent = roam + "/Microsoft/Windows/Recent";
    for (auto sub : {"", "/AutomaticDestinations", "/CustomDestinations"})
        for (auto& f : QDir(recent + sub).entryInfoList(QDir::Files | QDir::System | QDir::Hidden))
            if (f.fileName().compare("desktop.ini", Qt::CaseInsensitive)) *traces << Trace{"privacy.recent_files", {}, f.filePath(), {}};
    auto* list = new QListWidget; auto* clean = new QPushButton;
    v->addWidget(list); v->addWidget(clean, 0, Qt::AlignLeading);
    const QStringList titles{"privacy.browsing_history", "privacy.download_history", "privacy.cookies", "privacy.recent_files", "privacy.clipboard_history"};
    for (int i = 0; i < titles.size(); ++i) (new QListWidgetItem(list))->setCheckState(Qt::Unchecked);
    auto fill = [=] {
        for (int i = 0; i < titles.size(); ++i) {
            qint64 size = 0; for (auto& t : *traces) if (titles[i] == t.title) size += QFileInfo(t.file).size();
            list->item(i)->setText(T(titles[i]) + (i < 4 ? "  —  " + QLocale().formattedDataSize(size) : QString()));
        }
        clean->setText(T("system.clean_selected"));
    };
    QObject::connect(clean, &QPushButton::clicked, [=] {
        if (list->item(2)->checkState() == Qt::Checked && QMessageBox::warning(page, T("privacy.cookies"), T("privacy.you_will_be_signed_out"), QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes) return;
        if (QMessageBox::question(page, T("app.privacy"), T("system.selected_items_will_be_permanently")) != QMessageBox::Yes) return;
        int ok = 0, failed = 0;
        for (auto& t : *traces) {
            const int i = titles.indexOf(t.title);
            if (list->item(i)->checkState() != Qt::Checked || !QFileInfo::exists(t.file)) continue;
            (t.statements.isEmpty() ? QFile::remove(t.file) : sql(t.file, t.statements)) ? ++ok : ++failed;
        }
        if (list->item(4)->checkState() == Qt::Checked) {
            powershell("[void][Windows.ApplicationModel.DataTransfer.Clipboard,Windows.ApplicationModel.DataTransfer,ContentType=WindowsRuntime]; if([Windows.ApplicationModel.DataTransfer.Clipboard]::ClearHistory()){'ok'}").contains("ok") ? ++ok : ++failed;
            qApp->clipboard()->clear();
        }
        addLog("Privacy", QString("cleaned %1, failed %2").arg(ok).arg(failed));
        fill();
        QMessageBox::information(page, T("app.privacy"), T("privacy.succeeded_failed_2").arg(ok).arg(failed));
    });
    return fill;
}

#pragma once
static QSettings prefs() { return QSettings("Tavrynexo", "UnInstaller"); }
static std::function<void()> overviewPage(QWidget* page, QVBoxLayout* v, QListWidget* nav) {
    auto* smart = new QPushButton; auto* result = new QLabel; auto* storage = new QLabel; auto* recent = new QLabel;
    for (auto* l : {result, storage, recent}) { l->setAlignment(Qt::AlignCenter); l->setWordWrap(true); l->setTextFormat(Qt::PlainText); }
    auto* quick = new QGridLayout; auto buttons = std::make_shared<QList<QPushButton*>>();
    for (int i = 1; i <= 8; ++i) {
        auto* b = new QPushButton; *buttons << b; quick->addWidget(b, (i - 1) / 4, (i - 1) % 4);
        QObject::connect(b, &QPushButton::clicked, [=] { nav->setCurrentRow(i); });
    }
    v->addWidget(smart, 0, Qt::AlignCenter); v->addWidget(result); v->addWidget(storage); v->addLayout(quick); v->addWidget(recent); v->addStretch();
    auto info = [=] {
        QStringList disks, lines;
        for (auto& s : QStorageInfo::mountedVolumes()) if (s.isReady() && s.bytesTotal() > 0) {
            disks << s.rootPath() + "  " + bytes(s.bytesAvailable()) + " / " + bytes(s.bytesTotal());
            if (s.bytesAvailable() * 10 < s.bytesTotal()) disks.last() += "  ⚠";
        }
        storage->setText(T("tools.free_space") + "\n" + disks.join('\n'));
        if (!QSqlDatabase::database().isValid()) addLog("Tavrynexo", "history");
        QSqlQuery q("SELECT time,program,action FROM log WHERE action!='history' ORDER BY rowid DESC LIMIT 5");
        while (q.next()) lines << q.value(0).toString() + "  " + q.value(1).toString() + "  " + q.value(2).toString().left(70);
        recent->setText(T("home.recent_activity") + "\n" + lines.join('\n'));
    };
    QObject::connect(smart, &QPushButton::clicked, [=] {
        auto cfg = prefs(); page->setEnabled(false); qApp->setOverrideCursor(Qt::WaitCursor);
        QStringList out; const QString local = qEnvironmentVariable("LOCALAPPDATA");
        if (cfg.value("scanJunk", true).toBool()) {
            qint64 size = sweep(QDir::tempPath(), false) + sweep(qEnvironmentVariable("SystemRoot") + "/Temp", false);
            if (cfg.value("deepLevel", false).toBool())
                for (auto c : {"/Google/Chrome/User Data/Default/Cache", "/Microsoft/Edge/User Data/Default/Cache", "/CrashDumps"}) size += sweep(local + c, false);
            out << T("home.junk_files").arg(bytes(size));
        }
        if (cfg.value("scanRegistry", true).toBool()) out << T("home.registry_issues").arg(registryScan().size());
        if (cfg.value("scanStartup", true).toBool()) {
            int missing = 0;
            for (auto& s : startupItems()) { const QString exe = split(s.command).first; if (gone(exe)) ++missing; }
            out << T("home.broken_startup_items").arg(missing);
        }
        const QString now = QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm");
        cfg.setValue("lastScan", now); cfg.setValue("lastResult", out.join('\n'));
        result->setText(T("home.last_scan").arg(now) + "\n" + out.join('\n'));
        addLog("Smart Scan", out.join(", ")); info();
        qApp->restoreOverrideCursor(); page->setEnabled(true);
        if (cfg.value("notify", true).toBool() && QSystemTrayIcon::isSystemTrayAvailable()) {
            auto* tray = new QSystemTrayIcon(qApp->windowIcon(), page); tray->show();
            tray->showMessage("Tavrynexo", out.join('\n'));
            QTimer::singleShot(8000, tray, &QObject::deleteLater);
        }
    });
    return [=] {
        const char* names[] = {"app.uninstall_programs", "app.windows_apps", "app.browser_extensions", "app.startup", "app.junk_cleaner", "app.registry_cleaner", "app.privacy", "app.tools"};
        for (int i = 0; i < 8; ++i) buttons->at(i)->setText(T(names[i]));
        smart->setText(T("home.smart_scan"));
        auto cfg = prefs();
        result->setText(cfg.contains("lastScan") ? T("home.last_scan").arg(cfg.value("lastScan").toString()) + "\n" + cfg.value("lastResult").toString() : QString());
        info();
    };
}
static std::function<void()> settingsPage(QWidget* page, QVBoxLayout* v, std::function<void()> apply) {
    const QList<std::pair<const char*, const char*>> options{{"restorePoint", "home.create_a_restore_point_before"}, {"leftovers", "home.scan_for_leftovers_after_uninstall"},
        {"notify", "home.enable_notifications"}, {"scanJunk", "home.smart_scan_files"}, {"scanRegistry", "home.smart_scan_registry"},
        {"scanStartup", "home.smart_scan_startup"}, {"deepLevel", "home.extended_scan_level"}};
    auto boxes = std::make_shared<QList<QCheckBox*>>();
    for (auto& [key, text] : options) {
        auto* c = new QCheckBox; *boxes << c; v->addWidget(c);
        const QString k = key;
        QObject::connect(c, &QCheckBox::toggled, [k](bool on) { prefs().setValue(k, on); });
    }
    auto* fontLabel = new QLabel; auto* font = new QSpinBox; font->setRange(9, 16);
    auto* fontRow = new QHBoxLayout; fontRow->addWidget(fontLabel); fontRow->addWidget(font); fontRow->addStretch(); v->addLayout(fontRow);
    auto* windows = new QPushButton; auto* save = new QPushButton; auto* restore = new QPushButton; auto* reset = new QPushButton; auto* clear = new QPushButton;
    auto* h = new QHBoxLayout; for (auto* b : {windows, save, restore, reset, clear}) h->addWidget(b); v->addLayout(h);
    auto read = [=] {
        auto cfg = prefs();
        for (int i = 0; i < options.size(); ++i) { QSignalBlocker block(boxes->at(i)); boxes->at(i)->setChecked(cfg.value(options[i].first, QString(options[i].first) != "deepLevel").toBool()); }
        QSignalBlocker block(font); font->setValue(cfg.value("font", 11).toInt());
    };
    QObject::connect(font, &QSpinBox::valueChanged, [=](int n) { prefs().setValue("font", n); apply(); });
    QObject::connect(windows, &QPushButton::clicked, [] { QDesktopServices::openUrl(QUrl("ms-settings:startupapps")); });
    QObject::connect(save, &QPushButton::clicked, [=] {
        const QString f = QFileDialog::getSaveFileName(page, {}, "tavrynexo.ini", "*.ini"); if (f.isEmpty()) return;
        auto cfg = prefs(); QSettings out(f, QSettings::IniFormat); for (auto& k : cfg.allKeys()) out.setValue(k, cfg.value(k));
    });
    QObject::connect(restore, &QPushButton::clicked, [=] {
        const QString f = QFileDialog::getOpenFileName(page, {}, {}, "*.ini"); if (f.isEmpty()) return;
        auto cfg = prefs(); QSettings in(f, QSettings::IniFormat); for (auto& k : in.allKeys()) cfg.setValue(k, in.value(k));
        read(); apply();
    });
    QObject::connect(reset, &QPushButton::clicked, [=] { prefs().clear(); read(); apply(); });
    QObject::connect(clear, &QPushButton::clicked, [=] {
        if (QMessageBox::question(page, T("app.settings"), T("home.clear_the_activity_log")) != QMessageBox::Yes) return;
        addLog("Tavrynexo", "history"); QSqlQuery("DELETE FROM log");
    });
    return [=] {
        for (int i = 0; i < options.size(); ++i) boxes->at(i)->setText(T(options[i].second));
        fontLabel->setText(T("home.font_size")); windows->setText(T("home.start_with_windows")); save->setText(T("home.export_settings"));
        restore->setText(T("home.import_settings")); reset->setText(T("home.reset")); clear->setText(T("home.clear_log"));
        read();
    };
}

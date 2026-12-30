#pragma once
#include <shlwapi.h>
static QTreeWidget* table(QVBoxLayout* v) {
    auto* search = new QLineEdit; auto* list = new QTreeWidget; list->setRootIsDecorated(false); list->setIconSize({32, 32});
    search->setPlaceholderText("🔍"); v->addWidget(search); v->addWidget(list);
    QObject::connect(search, &QLineEdit::textChanged, [list](const QString& t) {
        for (int i = 0; i < list->topLevelItemCount(); ++i) list->topLevelItem(i)->setHidden(!list->topLevelItem(i)->text(0).contains(t, Qt::CaseInsensitive));
    });
    return list;
}
static QIcon storeApp(const QString& dir, const QString& package, const QString& id, QString& name) {
    QFile f(dir + "/AppxManifest.xml"); if (!f.open(QIODevice::ReadOnly)) return {};
    QXmlStreamReader x(&f); QString logo;
    while (!x.atEnd()) {
        if (x.readNext() != QXmlStreamReader::StartElement) continue;
        if (x.name() == u"DisplayName") {
            QString n = x.readElementText();
            if (n.startsWith("ms-resource:")) {
                const QString res = n.mid(12);
                const QString uri = "@{" + package + "?ms-resource://" + id + "/" + (res.startsWith("//") ? res.mid(2) : res.contains('/') ? res : "Resources/" + res) + "}";
                wchar_t b[512]; n = SHLoadIndirectString((LPCWSTR)uri.utf16(), b, 512, nullptr) == S_OK ? QString::fromWCharArray(b) : id;
            }
            name = n;
        } else if (x.name() == u"Logo") { logo = x.readElementText().replace('\\', '/'); break; }
    }
    const QFileInfo i(dir + "/" + logo);
    const auto found = i.dir().entryInfoList({i.completeBaseName() + "*." + i.suffix()}, QDir::Files, QDir::Size);
    return found.isEmpty() ? QIcon() : QIcon(found.first().filePath());
}
static QByteArray powershell(const QString& script) {
    QProcess p; p.start(sys("WindowsPowerShell\\v1.0\\powershell.exe"), {"-NoProfile", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script});
    if (!p.waitForFinished(120000) || p.exitCode()) return {};
    return p.readAllStandardOutput();
}
static std::function<void()> appsPage(QWidget* page, QVBoxLayout* v) {
    auto* list = table(v);
    auto* refresh = new QPushButton; auto* remove = new QPushButton;
    auto* h = new QHBoxLayout; h->addWidget(refresh); h->addWidget(remove); h->addStretch(); v->addLayout(h);
    auto load = [=] {
        page->setEnabled(false); qApp->setOverrideCursor(Qt::WaitCursor); list->clear();
        const auto doc = QJsonDocument::fromJson(powershell("ConvertTo-Json @(Get-AppxPackage | Select-Object Name,PackageFullName,Version,InstallLocation,IsFramework,NonRemovable,@{n='Kind';e={\"$($_.SignatureKind)\"}})"));
        for (const auto& value : doc.array()) {
            const auto o = value.toObject();
            const QString id = o["Name"].toString(), full = o["PackageFullName"].toString(), dir = o["InstallLocation"].toString();
            if (o["IsFramework"].toBool() || id == "RadwanAlmsora.TavrynexoUnInstaller") continue;
            QString name = id; const QIcon icon = storeApp(dir, full, id, name);
            const bool core = o["NonRemovable"].toBool() || o["Kind"].toString() == "System";
            static const QRegularExpression careful("^Microsoft\\.(WindowsStore|StorePurchaseApp|DesktopAppInstaller|SecHealthUI|WindowsTerminal|WindowsNotepad|Windows\\.Photos|.*Extension)");
            const QString safety = core ? T("apps.essential_kept") : careful.match(id).hasMatch() ? T("apps.not_recommended") : T("apps.removable");
            auto* it = new QTreeWidgetItem(list, {name, safety, o["Version"].toString(), o["Kind"].toString(),
                QFileInfo(dir).birthTime().date().toString(Qt::ISODate)});
            it->setIcon(0, icon); it->setData(0, Qt::UserRole, full); it->setToolTip(0, dir);
            if (!core) it->setCheckState(0, Qt::Unchecked);
        }
        list->setSortingEnabled(true); list->setColumnWidth(0, 300); list->resizeColumnToContents(1);
        qApp->restoreOverrideCursor(); page->setEnabled(true);
    };
    QObject::connect(refresh, &QPushButton::clicked, load);
    QObject::connect(remove, &QPushButton::clicked, [=] {
        QList<QTreeWidgetItem*> chosen; QStringList names;
        for (int i = 0; i < list->topLevelItemCount(); ++i)
            if (auto* it = list->topLevelItem(i); it->checkState(0) == Qt::Checked) { chosen << it; names << it->text(0) + "  (" + it->text(1) + ")"; }
        if (chosen.isEmpty() || QMessageBox::question(page, T("app.confirm_uninstall"), T("app.these_will_be_uninstalled") + names.join('\n')) != QMessageBox::Yes) return;
        for (auto* it : chosen) {
            QString full = it->data(0, Qt::UserRole).toString().replace('\'', "''");
            powershell("$ErrorActionPreference='Stop'; Remove-AppxPackage -Package '" + full + "'; 'ok'").contains("ok")
                ? addLog(it->text(0), "app removed") : void(QMessageBox::warning(page, it->text(0), T("system.failed_try_running_as_administrator")));
        }
        load();
    });
    return [=] {
        list->setHeaderLabels({T("app.program"), T("system.status"), T("app.version"), T("apps.source"), T("app.installed_on")});
        refresh->setText(T("app.refresh_list")); remove->setText(T("app.uninstall_selected"));
    };
}
static QJsonObject json(const QString& path) {
    QFile f(path); return f.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(f.readAll()).object() : QJsonObject();
}
static void addExtension(QTreeWidget* list, const QString& name, const QString& version, const QString& browser, const QString& state,
                         const QString& author, const QStringList& perms, const QIcon& icon, const QString& id, const QString& file) {
    static const QRegularExpression all("<all_urls>|^(\\*|https?)://\\*/.*"), risky("^(cookies|history|webRequest|nativeMessaging|debugger|proxy|management|clipboardRead)");
    const bool sensitive = !perms.filter(all).isEmpty() && !perms.filter(risky).isEmpty();
    auto* it = new QTreeWidgetItem(list, {name, browser, version, state, sensitive ? T("apps.sensitive_permissions") : QString(), author});
    it->setIcon(0, icon); it->setData(0, Qt::UserRole, id); it->setData(1, Qt::UserRole, file); it->setToolTip(0, perms.join('\n'));
    it->setData(2, Qt::UserRole, perms);
}
static QString policy(const QString& browser) {
    return QString("HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\") + (browser == "Chrome" ? "Google\\Chrome" : "Microsoft\\Edge") + "\\ExtensionInstallBlocklist";
}
static void scanExtensions(QTreeWidget* list) {
    list->clear();
    const QString local = qEnvironmentVariable("LOCALAPPDATA");
    const std::pair<QString, QString> chromium[] = {{"Chrome", local + "/Google/Chrome/User Data"}, {"Edge", local + "/Microsoft/Edge/User Data"}};
    for (auto& [browser, base] : chromium) {
        QSettings blocked(policy(browser), QSettings::Registry64Format); QStringList ids;
        for (auto& k : blocked.childKeys()) ids << blocked.value(k).toString();
        for (auto& profile : QDir(base).entryList({"Default", "Profile *"}, QDir::Dirs)) {
            const QDir ext(base + "/" + profile + "/Extensions");
            for (auto& id : ext.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
                const auto versions = QDir(ext.filePath(id)).entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Time);
                if (versions.isEmpty()) continue;
                const QString dir = ext.filePath(id + "/" + versions.first());
                const auto m = json(dir + "/manifest.json"); if (m.isEmpty()) continue;
                QString name = m["name"].toString();
                if (name.startsWith("__MSG_")) {
                    const QString want = name.mid(6, name.size() - 8);
                    const auto msgs = json(dir + "/_locales/" + m["default_locale"].toString() + "/messages.json");
                    for (auto k : msgs.keys()) if (!k.compare(want, Qt::CaseInsensitive)) name = msgs[k].toObject()["message"].toString();
                }
                QStringList perms;
                for (auto key : {"permissions", "host_permissions"}) for (const auto& p : m[key].toArray()) if (p.isString()) perms << p.toString();
                const auto icons = m["icons"].toObject();
                const QString icon = icons.contains("48") ? icons["48"].toString() : icons["128"].toString();
                addExtension(list, name, m["version"].toString(), browser, ids.contains(id) ? T("system.disabled") : T("apps.installed"),
                    m["author"].toString(), perms, QIcon(dir + "/" + icon), id, {});
            }
        }
    }
    const QDir profiles(qEnvironmentVariable("APPDATA") + "/Mozilla/Firefox/Profiles");
    for (auto& p : profiles.entryList(QDir::Dirs | QDir::NoDotAndDotDot))
        for (const auto& value : json(profiles.filePath(p + "/extensions.json"))["addons"].toArray()) {
            const auto a = value.toObject();
            if (a["type"].toString() != "extension" || a["location"].toString() != "app-profile") continue;
            QStringList perms;
            for (auto key : {"permissions", "origins"}) for (const auto& x : a["userPermissions"].toObject()[key].toArray()) perms << x.toString();
            const auto d = a["defaultLocale"].toObject();
            addExtension(list, d["name"].toString(), a["version"].toString(), "Firefox", a["active"].toBool() ? T("system.enabled") : T("system.disabled"),
                d["creator"].toString(), perms, {}, a["id"].toString(), a["path"].toString());
        }
}
static std::function<void()> extensionsPage(QWidget* page, QVBoxLayout* v) {
    auto* list = table(v);
    auto* refresh = new QPushButton; auto* toggle = new QPushButton; auto* remove = new QPushButton; auto* info = new QPushButton;
    auto* h = new QHBoxLayout; for (auto* b : {refresh, toggle, remove, info}) h->addWidget(b); h->addStretch(); v->addLayout(h);
    auto load = [=] { scanExtensions(list); list->setColumnWidth(0, 280); };
    QObject::connect(refresh, &QPushButton::clicked, load);
    QObject::connect(info, &QPushButton::clicked, [=] {
        if (auto* it = list->currentItem()) QMessageBox::information(page, it->text(0), T("apps.requested_permissions") + it->data(2, Qt::UserRole).toStringList().join('\n'));
    });
    QObject::connect(toggle, &QPushButton::clicked, [=] {
        auto* it = list->currentItem(); if (!it) return;
        if (it->text(1) == "Firefox") { QMessageBox::information(page, it->text(0), T("apps.disable_it_inside_the_browser")); return; }
        const QString id = it->data(0, Qt::UserRole).toString();
        QSettings s(policy(it->text(1)), QSettings::Registry64Format);
        bool blocked = false; int n = 1;
        for (auto& k : s.childKeys()) if (s.value(k).toString() == id) { s.remove(k); blocked = true; }
        if (!blocked) { while (s.contains(QString::number(n))) ++n; s.setValue(QString::number(n), id); }
        s.sync();
        if (s.status() != QSettings::NoError) QMessageBox::warning(page, it->text(0), T("system.failed_try_running_as_administrator"));
        else { addLog(it->text(0), blocked ? "extension enabled" : "extension blocked"); QMessageBox::information(page, it->text(0), T("apps.restart_the_browser_it_may")); load(); }
    });
    QObject::connect(remove, &QPushButton::clicked, [=] {
        auto* it = list->currentItem(); if (!it) return;
        if (it->text(1) != "Firefox") { QMessageBox::information(page, it->text(0), T("apps.remove_it_on_the_browser")); 
            qApp->clipboard()->setText((it->text(1) == "Edge" ? "edge" : "chrome") + QString("://extensions/?id=") + it->data(0, Qt::UserRole).toString()); return; }
        if (QMessageBox::question(page, it->text(0), T("apps.close_firefox_first_remove_with")) != QMessageBox::Yes) return;
        const QString file = it->data(1, Qt::UserRole).toString();
        const QString backup = dataDir() + "/Backups/firefox_" + QDateTime::currentDateTime().toString("yyyyMMdd_HHmmss_zzz") + "_" + QFileInfo(file).fileName();
        QDir().mkpath(dataDir() + "/Backups");
        if (file.endsWith(".xpi") && QDir().rename(file, backup)) { addLog(it->text(0), "extension removed"); load(); }
        else QMessageBox::warning(page, it->text(0), T("system.failed_try_running_as_administrator"));
    });
    return [=] {
        list->setHeaderLabels({T("app.program"), T("apps.browser"), T("app.version"), T("system.status"), T("apps.alert"), T("apps.developer")});
        refresh->setText(T("app.refresh_list")); toggle->setText(T("system.enable_disable")); remove->setText(T("app.uninstall_selected")); info->setText(T("apps.permissions"));
    };
}

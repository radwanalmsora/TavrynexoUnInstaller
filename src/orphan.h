#pragma once
static QList<Item> orphanScan() {
    const auto all = scan();
    QList<Item> out; QSet<QString> seen, known;
    auto add = [&](Item i) { i.strong = false; const QString id = i.type + QString::number(i.bits) + i.path.toLower(); if (!seen.contains(id)) { seen << id; out << i; } };
    for (auto& p : all) { known << key(p.name) << key(p.publisher); }
    // 1) برامج أزالها Tavrynexo سابقاً ولم تعد مثبتة
    if (!QSqlDatabase::database().isValid()) addLog("Tavrynexo", "history");
    QSqlQuery q("SELECT DISTINCT program FROM log WHERE action='uninstalled'");
    while (q.next()) {
        const QString name = q.value(0).toString();
        if (known.contains(key(name))) continue;
        Program old{}; old.name = name; old.root = HKEY_CURRENT_USER;
        for (auto& i : deepScan(old, all, false)) add(i);
    }
    // 2) اختصارات تشير إلى ملفات غير موجودة
    QStringList places = QStandardPaths::standardLocations(QStandardPaths::ApplicationsLocation) + QStandardPaths::standardLocations(QStandardPaths::DesktopLocation);
    places.removeDuplicates();
    for (auto& place : places) {
        QDirIterator l(place, {"*.lnk"}, QDir::Files | QDir::System, QDirIterator::Subdirectories);
        while (l.hasNext()) { const QFileInfo f(l.next()); if (gone(f.symLinkTarget())) add({'F', f.filePath(), false, 0}); }
    }
    // 3) مجلدات برامج قديمة بلا أي ملف تنفيذي ولا ترتبط ببرنامج مثبت
    static const QRegularExpression system("^(common files|windows.*|microsoft.*|modifiablewindowsapps|internet explorer|reference assemblies|msbuild|dotnet|uninstall information)$",
        QRegularExpression::CaseInsensitiveOption);
    for (const QString base : {qEnvironmentVariable("ProgramFiles"), qEnvironmentVariable("ProgramFiles(x86)"), qEnvironmentVariable("LOCALAPPDATA") + "/Programs"}) {
        for (auto& d : QDir(base).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot)) {
            qApp->processEvents(QEventLoop::ExcludeUserInputEvents);
            if (d.isSymLink() || d.isJunction() || system.match(d.fileName()).hasMatch() || known.contains(key(d.fileName()))
                || d.lastModified().daysTo(QDateTime::currentDateTime()) < 30) continue;
            const QString path = QDir::cleanPath(d.filePath()).toLower() + "/";
            bool used = false;
            for (auto& p : all)
                for (const QString& ref : {p.location, p.uninstall, p.icon})
                    used = used || (QDir::fromNativeSeparators(ref).remove('"').toLower() + "/").contains(path);
            if (!used && !QDirIterator(d.filePath(), {"*.exe", "*.dll", "*.sys"}, QDir::Files, QDirIterator::Subdirectories).hasNext())
                add({'D', d.filePath(), false, 0});
        }
    }
    return out;
}

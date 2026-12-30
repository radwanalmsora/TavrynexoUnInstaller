#pragma once
#include <QtSql>
struct Item { char type; QString path; bool strong; int bits; }; // K سجل، D مجلد، F اختصار، S خدمة، J مهمة

static QString sys(const QString& exe) { return qEnvironmentVariable("SystemRoot") + "\\System32\\" + exe; }
static bool cmd(const QString& exe, const QStringList& a) { return QProcess::execute(sys(exe), a) == 0; }
static QString dataDir() { QString d = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation); QDir().mkpath(d); return d; }
static void addLog(const QString& program, const QString& action) {
    auto db = QSqlDatabase::database();
    if (!db.isValid()) { db = QSqlDatabase::addDatabase("QSQLITE"); db.setDatabaseName(dataDir() + "/history.db"); db.open();
        QSqlQuery("CREATE TABLE IF NOT EXISTS log(time TEXT, program TEXT, action TEXT)"); }
    QSqlQuery q; q.prepare("INSERT INTO log VALUES(datetime('now','localtime'),?,?)"); q.addBindValue(program); q.addBindValue(action); q.exec();
}
// مطابقة تامة للاسم بعد حذف الإصدار والمعمارية (بدون مطابقة جزئية)
static QString key(QString s) {
    static const QRegularExpression noise("\\(.*?\\)|\\bv?\\d+(\\.\\d+)+\\b|\\b(x64|x86|64-bit|32-bit)\\b", QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression other("[^\\p{L}\\p{N}+]");
    return s.remove(noise).toLower().remove(other);
}
static QList<Item> deepScan(const Program& p, const QList<Program>& all, bool force) {
    QList<Item> out;
    const QString name = key(p.name), pub = key(p.publisher);
    bool unique = name.size() >= 3 && !QStringList{"microsoft", "windows", "google", "classes", "policies", "programs", "commonfiles"}.contains(name);
    for (auto& o : all) if (o.key != p.key && key(o.name) == name) unique = false;
    QString loc = safeLeftover(p.location, all, p) ? QDir::cleanPath(QDir::fromNativeSeparators(QString(p.location).remove('"'))) : QString();
    auto under = [&](const QString& s) { return !loc.isEmpty() && (QDir::fromNativeSeparators(s) + "/").remove('"').contains(loc + "/", Qt::CaseInsensitive); };

    if (!loc.isEmpty() && QFileInfo(loc).isDir()) out << Item{'D', loc, true, 0};
    if (unique) for (auto v : {"LOCALAPPDATA", "APPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)"}) {
        QDir root(qEnvironmentVariable(v));
        for (auto& d : root.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
            if (key(d) == name) out << Item{'D', root.filePath(d), false, 0};
            else if (!pub.isEmpty() && key(d) == pub)
                for (auto& c : QDir(root.filePath(d)).entryList(QDir::Dirs | QDir::NoDotAndDotDot))
                    if (key(c) == name) out << Item{'D', root.filePath(d + "/" + c), false, 0};
        }
    }
    const std::pair<QString, int> hives[] = {{"HKEY_CURRENT_USER\\Software", 64}, {"HKEY_LOCAL_MACHINE\\SOFTWARE", 64}, {"HKEY_LOCAL_MACHINE\\SOFTWARE", 32}};
    if (unique) for (auto& [h, bits] : hives) {
        QSettings r(h, bits == 64 ? QSettings::Registry64Format : QSettings::Registry32Format);
        for (auto& g : r.childGroups()) {
            if (key(g) == name) out << Item{'K', h + "\\" + g, false, bits};
            else if (!pub.isEmpty() && key(g) == pub) {
                r.beginGroup(g);
                for (auto& c : r.childGroups()) if (key(c) == name) out << Item{'K', h + "\\" + g + "\\" + c, false, bits};
                r.endGroup();
            }
        }
    }
    const QString services = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services";
    QSettings s(services, QSettings::Registry64Format);
    for (auto& g : s.childGroups()) if (under(s.value(g + "/ImagePath").toString())) out << Item{'S', g, true, 64};
    QDir tasks(sys("Tasks"));
    QDirIterator t(tasks.path(), QDir::Files, QDirIterator::Subdirectories);
    while (t.hasNext()) {
        QFile f(t.next()); if (!f.open(QIODevice::ReadOnly)) continue;
        if (under(QStringDecoder(QStringDecoder::Utf16)(f.readAll()))) out << Item{'J', tasks.relativeFilePath(f.fileName()), true, 0};
    }
    QStringList places = QStandardPaths::standardLocations(QStandardPaths::ApplicationsLocation) + QStandardPaths::standardLocations(QStandardPaths::DesktopLocation);
    places << qEnvironmentVariable("PUBLIC") + "/Desktop";
    places.removeDuplicates();
    for (auto& place : places) {
        QDirIterator l(place, {"*.lnk"}, QDir::Files | QDir::System, QDirIterator::Subdirectories);
        while (l.hasNext()) { QFileInfo f(l.next());
            if (under(f.symLinkTarget())) out << Item{'F', f.filePath(), true, 0};
            else if (unique && key(f.completeBaseName()) == name) out << Item{'F', f.filePath(), false, 0};
        }
    }
    if (force) out << Item{'K', QString(p.root == HKEY_CURRENT_USER ? "HKEY_CURRENT_USER\\" : "HKEY_LOCAL_MACHINE\\") + p.key, true, p.view == KEY_WOW64_32KEY ? 32 : 64};
    return out;
}
static bool removeItem(const Item& i, const QString& backup, int n) {
    const QString file = backup + "/" + QString::number(n);
    const QString view = i.bits == 32 ? "/reg:32" : "/reg:64";
    if (i.type == 'K') return cmd("reg.exe", {"export", i.path, file + ".reg", "/y", view}) && cmd("reg.exe", {"delete", i.path, "/f", view});
    if (i.type == 'S') {
        if (!cmd("reg.exe", {"export", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + i.path, file + ".reg", "/y"})) return false;
        cmd("sc.exe", {"stop", i.path}); return cmd("sc.exe", {"delete", i.path});
    }
    if (i.type == 'J') return QFile::copy(sys("Tasks/" + i.path), file + ".xml") && cmd("schtasks.exe", {"/delete", "/tn", i.path, "/f"});
    return QDir().rename(i.path, file + "_" + QFileInfo(i.path).fileName()); // نقل إلى النسخة الاحتياطية
}
static void review(QWidget* parent, const QString& title, const QList<Item>& items) {
    if (items.isEmpty()) { QMessageBox::information(parent, title, T("leftovers.no_leftovers_found")); return; }
    QDialog d(parent); d.setWindowTitle(title); d.resize(680, 420);
    auto* v = new QVBoxLayout(&d); auto* list = new QListWidget;
    v->addWidget(new QLabel(T("leftovers.review_and_check_what_to")));
    for (auto& i : items) {
        const char* kind = i.type == 'K' ? "leftovers.registry" : i.type == 'D' ? "leftovers.folder" : i.type == 'F' ? "leftovers.shortcut" : i.type == 'S' ? "leftovers.service" : "leftovers.scheduled_task";
        auto* row = new QListWidgetItem(T(kind) + ": " + i.path, list); row->setCheckState(i.strong ? Qt::Checked : Qt::Unchecked);
    }
    auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    QObject::connect(box, &QDialogButtonBox::accepted, &d, &QDialog::accept);
    QObject::connect(box, &QDialogButtonBox::rejected, &d, &QDialog::reject);
    v->addWidget(list); v->addWidget(box);
    if (d.exec() != QDialog::Accepted) return;
    const QString backup = dataDir() + "/Backups/" + QDateTime::currentDateTime().toString("yyyyMMdd_HHmmss_zzz");
    QDir().mkpath(backup);
    QFile index(backup + "/index.txt"); index.open(QIODevice::WriteOnly);
    int ok = 0, failed = 0;
    for (int n = 0; n < items.size(); ++n) {
        if (list->item(n)->checkState() != Qt::Checked) continue;
        index.write(QString("%1\t%2\t%3\n").arg(n).arg(items[n].type).arg(items[n].path).toUtf8());
        const bool done = removeItem(items[n], backup, n); done ? ++ok : ++failed;
        addLog(title, QString(done ? "removed " : "FAILED ") + items[n].path);
    }
    QMessageBox::information(parent, title, T("leftovers.done_failed_2_backup_3").arg(ok).arg(failed).arg(backup));
}
static void deepClean(QWidget* parent, const Program& p, const QList<Program>& all, bool force) {
    review(parent, p.name, deepScan(p, all, force));
}
static bool restorePoint() {
    return QProcess::execute(sys("WindowsPowerShell\\v1.0\\powershell.exe"), {"-NoProfile", "-Command",
        "$ErrorActionPreference='Stop'; $w=$null; Checkpoint-Computer -Description 'Tavrynexo' -WarningVariable w; if($w){exit 1}"}) == 0;
}
static void showHistory(QWidget* parent) {
    addLog("Tavrynexo", "history");
    QDialog d(parent); d.resize(720, 420); d.setWindowTitle(T("app.history_and_backups"));
    auto* v = new QVBoxLayout(&d); auto* text = new QPlainTextEdit; text->setReadOnly(true);
    QSqlQuery q("SELECT time,program,action FROM log WHERE action!='history' ORDER BY rowid DESC LIMIT 500");
    while (q.next()) text->appendPlainText(q.value(0).toString() + "  " + q.value(1).toString() + "  " + q.value(2).toString());
    auto* open = new QPushButton(T("leftovers.open_backup_folder"));
    QObject::connect(open, &QPushButton::clicked, [] { QDesktopServices::openUrl(QUrl::fromLocalFile(dataDir())); });
    v->addWidget(text); v->addWidget(open); d.exec();
}

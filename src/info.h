#pragma once
static const char* const MAIL = "retwan.tech@gmail.com";
static const char* const VERSION = "1.0.0";
static void logMessage(QtMsgType, const QMessageLogContext&, const QString& m) {
    QFile f(dataDir() + "/app.log");
    if (f.open(QIODevice::Append)) f.write((QDateTime::currentDateTime().toString(Qt::ISODate) + " " + m + "\n").toUtf8());
}
static QString diagnostics() {
    return QString("Tavrynexo UnInstaller %1\nQt %2\n%3 (%4)\nAdmin: %5\nLanguage: %6").arg(VERSION, qVersion(), QSysInfo::prettyProductName(),
        QSysInfo::currentCpuArchitecture(), IsUserAnAdmin() ? "yes" : "no", T("meta.code"));
}
static void mail(const QString& subject) {
    QUrl u(QString("mailto:") + MAIL); QUrlQuery q; q.addQueryItem("subject", "Tavrynexo: " + subject); q.addQueryItem("body", "\n\n---\n" + diagnostics()); u.setQuery(q);
    QDesktopServices::openUrl(u);
}
static void openStore() { QDesktopServices::openUrl(QUrl("ms-windows-store://pdp/?productid=9NCQWVJBZPT3")); }
static std::function<void()> aboutPage(QWidget*, QVBoxLayout* v) {
    auto* logo = new QLabel; logo->setPixmap(QPixmap(":/app.png").scaled(128, 128, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    auto* text = new QLabel; text->setWordWrap(true); text->setAlignment(Qt::AlignCenter); text->setTextInteractionFlags(Qt::TextSelectableByMouse);
    auto* update = new QPushButton;
    v->addStretch(); v->addWidget(logo, 0, Qt::AlignCenter); v->addWidget(text); v->addWidget(update, 0, Qt::AlignCenter); v->addStretch();
    QObject::connect(update, &QPushButton::clicked, openStore);
    return [=] {
        text->setText(QString("Tavrynexo UnInstaller %1\n").arg(VERSION) + T("about.edition") + "\n" + T("app.developer").arg(T("app.developer_name"))
            + "\n© 2026 " + T("app.developer_name") + "\n\n" + T("about.license") + "\n\n" + T("about.third_party") + "\nQt 6 (LGPL v3) — qt.io/licensing\nSQLite (Public Domain)\nMicrosoft Visual C++ Runtime");
        update->setText(T("help.updates"));
    };
}
static std::function<void()> helpPage(QWidget* page, QVBoxLayout* v) {
    auto* tabs = new QTabWidget; QList<QPlainTextEdit*> texts;
    for (int i = 0; i < 4; ++i) { auto* t = new QPlainTextEdit; t->setReadOnly(true); texts << t; tabs->addTab(t, QString()); }
    auto* grid = new QGridLayout; QList<QPushButton*> b;
    for (int i = 0; i < 5; ++i) { b << new QPushButton; grid->addWidget(b[i], i / 3, i % 3); }
    v->addWidget(tabs); v->addLayout(grid);
    QObject::connect(b[0], &QPushButton::clicked, [] { mail("Support"); });
    QObject::connect(b[1], &QPushButton::clicked, [] { mail("Bug report"); });
    QObject::connect(b[2], &QPushButton::clicked, [] { mail("Feature request"); });
    QObject::connect(b[3], &QPushButton::clicked, openStore);
    QObject::connect(b[4], &QPushButton::clicked, [=] {
        const QString path = QFileDialog::getSaveFileName(page, {}, "tavrynexo-log.txt", "*.txt"); if (path.isEmpty()) return;
        QFile out(path); if (!out.open(QIODevice::WriteOnly)) return;
        out.write((diagnostics() + "\n\n").toUtf8());
        QFile in(dataDir() + "/app.log"); if (in.open(QIODevice::ReadOnly)) out.write(in.readAll());
        if (!QSqlDatabase::database().isValid()) addLog("Tavrynexo", "history");
        QSqlQuery q("SELECT time,program,action FROM log WHERE action!='history'");
        while (q.next()) out.write((q.value(0).toString() + " " + q.value(1).toString() + " " + q.value(2).toString() + "\n").toUtf8());
    });
    return [=] {
        const char* titles[] = {"help.guide", "help.faq", "help.trouble"};
        const char* bodies[] = {"help.guide_text", "help.faq_text", "help.trouble_text"};
        for (int i = 0; i < 3; ++i) { tabs->setTabText(i, T(titles[i])); texts[i]->setPlainText(T(bodies[i])); }
        tabs->setTabText(3, T("help.diagnostics")); texts[3]->setPlainText(diagnostics() + "\n" + MAIL);
        const char* names[] = {"help.contact", "help.bug", "help.feature", "help.updates", "help.export"};
        for (int i = 0; i < 5; ++i) b[i]->setText(T(names[i]));
    };
}

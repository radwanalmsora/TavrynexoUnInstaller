#pragma once
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
// النصوص في locales/*.json ، والإنجليزية بديل عند غياب مفتاح
inline int lang = 0;
inline QString T(const QString& key) {
    static const auto tables = [] {
        QList<QJsonObject> all;
        for (const char* code : {"ar", "en", "es", "ja", "fr"}) {
            QFile f(QString(":/locales/%1.json").arg(code));
            all << (f.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(f.readAll()).object() : QJsonObject());
        }
        return all;
    }();
    return tables[lang].value(key).toString(tables[1].value(key).toString(key));
}

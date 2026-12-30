#pragma once
#include <wscapi.h>
static bool regKeyExists(const wchar_t* path) {
    HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return false;
    RegCloseKey(k); return true;
}
static std::function<void()> statusPanel(QWidget* page, QVBoxLayout* v) {
    auto* label = new QLabel; label->setAlignment(Qt::AlignCenter); label->setWordWrap(true); label->setTextFormat(Qt::PlainText);
    v->addWidget(label);
    auto update = [=] {
        QStringList state, alerts;
        MEMORYSTATUSEX m{sizeof(m)};
        if (GlobalMemoryStatusEx(&m)) {
            state << T("status.memory").arg(m.dwMemoryLoad);
            if (m.dwMemoryLoad >= 85) alerts << T("status.memory_high");
        }
        const quint64 days = GetTickCount64() / 86400000ULL;
        state << T("status.uptime").arg(days);
        if (days >= 7) alerts << T("status.restart_advised");
        if (regKeyExists(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending")
            || regKeyExists(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired"))
            alerts << T("status.restart_pending");
        const std::pair<DWORD, const char*> providers[] = {{WSC_SECURITY_PROVIDER_ANTIVIRUS, "status.antivirus"}, {WSC_SECURITY_PROVIDER_FIREWALL, "status.firewall"}};
        for (auto& [id, key] : providers) {
            WSC_SECURITY_PROVIDER_HEALTH health;
            if (WscGetSecurityProviderHealth(id, &health) == S_OK && health != WSC_SECURITY_PROVIDER_HEALTH_GOOD) alerts << T(key);
        }
        for (auto& s : QStorageInfo::mountedVolumes())
            if (s.isReady() && !s.isReadOnly() && s.bytesTotal() > 0 && s.bytesAvailable() * 10 < s.bytesTotal())
                alerts << T("status.disk_low").arg(s.rootPath());
        int broken = 0;
        for (auto& p : scan()) {
            const QString exe = split(p.uninstall).first;
            if (gone(exe)) ++broken;
        }
        if (broken) alerts << T("status.broken").arg(broken);
        const QString head = alerts.isEmpty() ? T("status.good") : T("status.count").arg(alerts.size());
        label->setText(head + "\n" + state.join("   |   ") + (alerts.isEmpty() ? QString() : "\n⚠ " + alerts.join("\n⚠ ")));
    };
    auto* timer = new QTimer(page);
    QObject::connect(timer, &QTimer::timeout, [=] { if (label->isVisible()) update(); });
    timer->start(30000);
    return update;
}

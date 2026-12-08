#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <atomic>
#include "UrlScanner.h"

namespace CyberGuard {

struct DeviceThreatFinding {
    QString filePath;
    QString fileName;
    qint64 fileSizeBytes = 0;
    QString sha256Hash;
    ThreatLevel riskLevel = ThreatLevel::Suspicious;
    QString detectionName;
    QString reason;
};

class DeviceScanWorker : public QObject {
    Q_OBJECT

public:
    explicit DeviceScanWorker(const QStringList &targetDirs, bool isArabic, QObject *parent = nullptr);
    ~DeviceScanWorker() override = default;

    void requestCancel() { m_cancelled.store(true); }

public slots:
    void startScan();

signals:
    void progressUpdated(int filesScanned, int threatsFound, const QString &currentPath);
    void threatDetected(const DeviceThreatFinding &finding);
    void scanFinished(int totalFilesScanned, int totalThreatsFound, bool wasCancelled);

private:
    QString trText(const QString &en, const QString &ar) const;
    bool inspectFile(const QString &filePath, DeviceThreatFinding &outFinding) const;
    QString computeSha256(const QString &filePath) const;

    QStringList m_targetDirs;
    bool m_isArabic = false;
    std::atomic<bool> m_cancelled{false};
};

} // namespace CyberGuard

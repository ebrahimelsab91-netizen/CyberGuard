#pragma once
#include <QDialog>
#include <QLabel>
#include <QPushButton>
#include <QProgressBar>
#include <QTableWidget>
#include <QTabWidget>
#include <QThread>
#include <vector>
#include "../domain/DeviceScanner.h"
#include "../persistence/DatabaseManager.h"

namespace CyberGuard {

class DeviceScannerDialog : public QDialog {
    Q_OBJECT

public:
    explicit DeviceScannerDialog(QWidget *parent = nullptr);
    ~DeviceScannerDialog() override;

    void setLanguage(bool isArabic);

signals:
    void threatRegisteredAsVulnerability();

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void onQuickScanClicked();
    void onFolderScanClicked();
    void onHomeScanClicked();
    void onStopScanClicked();

    void onWorkerProgress(int filesScanned, int threatsFound, const QString &currentPath);
    void onWorkerThreatDetected(const DeviceThreatFinding &finding);
    void onWorkerFinished(int totalFiles, int totalThreats, bool wasCancelled);

    void onSelectionChanged();
    void onQuarantineSelectedClicked();
    void onDeleteSelectedClicked();
    void onVerifyVirusTotalClicked();
    void onRegisterVulnClicked();
    void onOpenLocationClicked();

    void refreshQuarantineTable();
    void onQuarantineSelectionChanged();
    void onRestoreQuarantinedClicked();
    void onDeleteQuarantinedClicked();

private:
    void setupUi();
    void applyTheme();
    void startScanDirs(const QStringList &dirs, const QString &modeTitle);
    void stopActiveScan();
    void updateActionButtons();
    void updateQuarantineButtons();
    bool moveFileSafely(const QString &srcPath, const QString &dstPath);
    QString trText(const QString &en, const QString &ar) const;

    QLabel *m_titleLabel = nullptr;
    QLabel *m_subtitleLabel = nullptr;
    QLabel *m_safetyBanner = nullptr;
    QTabWidget *m_tabs = nullptr;

    // Scan Tab
    QPushButton *m_btnQuickScan = nullptr;
    QPushButton *m_btnFolderScan = nullptr;
    QPushButton *m_btnHomeScan = nullptr;
    QPushButton *m_btnStopScan = nullptr;

    QLabel *m_statsLabel = nullptr;
    QLabel *m_currentPathLabel = nullptr;
    QProgressBar *m_progressBar = nullptr;

    QTableWidget *m_table = nullptr;

    QPushButton *m_btnQuarantineFile = nullptr;
    QPushButton *m_btnDeleteFile = nullptr;
    QPushButton *m_btnVerifyVt = nullptr;
    QPushButton *m_btnRegisterVuln = nullptr;
    QPushButton *m_btnOpenLocation = nullptr;

    // Quarantine Vault Tab
    QLabel *m_quarantineHintLabel = nullptr;
    QTableWidget *m_quarantineTable = nullptr;
    QPushButton *m_btnRestoreQuarantine = nullptr;
    QPushButton *m_btnDeleteQuarantine = nullptr;
    QPushButton *m_btnRefreshQuarantine = nullptr;

    QPushButton *m_btnClose = nullptr;

    QThread *m_scanThread = nullptr;
    DeviceScanWorker *m_worker = nullptr;
    std::vector<DeviceThreatFinding> m_findings;
    std::vector<QuarantineEntry> m_quarantineEntries;
    bool m_isScanning = false;
    bool m_isArabic = false;
};

} // namespace CyberGuard

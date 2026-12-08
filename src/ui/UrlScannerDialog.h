#pragma once
#include <QDialog>
#include <QLineEdit>
#include <QPushButton>
#include <QProgressBar>
#include <QLabel>
#include <QTextBrowser>
#include <QTabWidget>
#include "../domain/UrlScanner.h"
#include "../domain/FileScanner.h"

namespace CyberGuard {

class UrlScannerDialog : public QDialog {
    Q_OBJECT

public:
    enum class ScanMode { Url = 0, File = 1 };

    explicit UrlScannerDialog(QWidget *parent = nullptr);
    ~UrlScannerDialog() override = default;

    void setLanguage(bool isArabic);
    void setActiveTab(ScanMode mode);
    void scanLocalFile(const QString &filePath);

protected:
    void dragEnterEvent(QDragEnterEvent *event) override;
    void dropEvent(QDropEvent *event) override;

signals:
    void threatRegisteredAsVulnerability();

private slots:
    void onStartScanClicked();
    void onBrowseFileClicked();
    void onStartFileScanClicked();
    void onScanProgress(int percent, const QString &status);
    void onScanCompleted(const UrlScanReport &report);
    void onFileScanCompleted(const FileScanReport &report);
    void onScanError(const QString &error);
    void onRegisterThreatClicked();
    void onSampleSafeClicked();
    void onSampleDangerousClicked();

private:
    void setupUi();
    void applyTheme();
    QString trText(const QString &en, const QString &ar) const;
    QString formatFileSize(qint64 bytes) const;
    void renderReport(const UrlScanReport &report);
    void renderFileReport(const FileScanReport &report);

    QLabel *m_titleLabel = nullptr;
    QLabel *m_subtitleLabel = nullptr;
    QTabWidget *m_modeTabs = nullptr;

    // URL Tab Widgets
    QLabel *m_lblPresets = nullptr;
    QPushButton *m_btnSafe = nullptr;
    QPushButton *m_btnDanger = nullptr;
    QLineEdit *m_urlInput = nullptr;
    QPushButton *m_btnScan = nullptr;

    // File Tab Widgets
    QLineEdit *m_filePathInput = nullptr;
    QPushButton *m_btnBrowseFile = nullptr;
    QPushButton *m_btnScanFile = nullptr;
    QLabel *m_lblFileHint = nullptr;

    // Shared VirusTotal Key & Progress
    QLabel *m_lblVt = nullptr;
    QLineEdit *m_apiKeyInput = nullptr;
    QProgressBar *m_progressBar = nullptr;
    QLabel *m_statusLabel = nullptr;

    // Results Display
    QWidget *m_resultsContainer = nullptr;
    QLabel *m_verdictBadge = nullptr;
    QLabel *m_scoreLabel = nullptr;
    QTextBrowser *m_detailsBrowser = nullptr;
    QPushButton *m_btnRegisterThreat = nullptr;
    QPushButton *m_btnClose = nullptr;

    UrlScanner *m_scanner = nullptr;
    FileScanner *m_fileScanner = nullptr;
    UrlScanReport m_lastReport;
    FileScanReport m_lastFileReport;
    bool m_hasReport = false;
    bool m_lastScanIsFile = false;
    bool m_isArabic = false;
};

} // namespace CyberGuard

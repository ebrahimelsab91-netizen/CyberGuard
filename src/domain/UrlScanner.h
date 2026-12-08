#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QNetworkAccessManager>
#include <QNetworkReply>

namespace CyberGuard {

enum class ThreatLevel {
    Safe,        // Clean, trusted, TLS active
    Suspicious,  // Lacks security headers, raw IP, or questionable pattern
    Malicious    // Phishing keywords, known dangerous extension, or flagged by engines
};

struct UrlScanReport {
    QString rawUrl;
    QUrl parsedUrl;
    ThreatLevel level = ThreatLevel::Safe;
    int safetyScore = 100; // 0 (Worst) to 100 (Cleanest)

    // Technical Inspection Details
    bool usesHttps = false;
    bool isDirectIpAddress = false;
    bool hasDangerousDownloadExtension = false;
    bool hasPhishingPatterns = false;
    bool hasHstsHeader = false;
    bool hasCspHeader = false;
    bool hasXFrameOptions = false;
    bool sslHandshakeFailed = false;
    int vtMaliciousCount = 0;
    int vtSuspiciousCount = 0;
    int httpStatusCode = 0;
    QString serverHeader;

    // Explanations for the user and security analysts
    QStringList riskFindings;
    QStringList securityStrengths;
    QString summaryVerdict;

    // Helper to generate a Vulnerability object for CyberGuard's database
    bool canConvertToVulnerability() const {
        return level != ThreatLevel::Safe;
    }
};

class UrlScanner : public QObject {
    Q_OBJECT

public:
    explicit UrlScanner(QObject *parent = nullptr);
    ~UrlScanner() override = default;

    /**
     * @brief Initiates an asynchronous URL scan.
     * @param urlString The web address to check.
     * @param vtApiKey Optional VirusTotal API key for live multi-engine lookup.
     * @param isArabic Whether report strings should be formatted in Arabic.
     */
    void analyzeUrl(const QString &urlString, const QString &vtApiKey = "", bool isArabic = false);

signals:
    void progressUpdated(int percentage, const QString &stepDescription);
    void analysisFinished(const UrlScanReport &report);
    void analysisError(const QString &errorMessage);

private slots:
    void onNetworkReplyFinished(QNetworkReply *reply);

private:
    QString trText(const QString &en, const QString &ar) const;
    void performHeuristicAnalysis(UrlScanReport &report);
    void calculateSafetyScore(UrlScanReport &report);
    void queryVirusTotal(const QString &url, const QString &apiKey);

    QNetworkAccessManager *m_netManager;
    UrlScanReport m_currentReport;
    QString m_apiKey;
    bool m_waitingForVirusTotal = false;
    bool m_isArabic = false;
};

} // namespace CyberGuard

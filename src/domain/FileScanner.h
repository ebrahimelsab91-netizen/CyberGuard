#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QJsonObject>
#include "UrlScanner.h"

namespace CyberGuard {

struct FileScanReport {
    QString filePath;
    QString fileName;
    qint64 fileSizeBytes = 0;
    QString md5Hash;
    QString sha256Hash;
    QString detectedMagicType;

    ThreatLevel level = ThreatLevel::Safe;
    int safetyScore = 100;

    // Local Static & Structural Checks
    bool hasDangerousExtension = false;
    bool hasDoubleExtension = false;
    bool hasExtensionMismatch = false;

    // VirusTotal Multi-Engine Intelligence
    bool vtChecked = false;
    bool vtUploaded = false;
    int vtMaliciousCount = 0;
    int vtSuspiciousCount = 0;
    int vtHarmlessCount = 0;
    int vtUndetectedCount = 0;
    QString vtSuggestedThreatLabel;
    QStringList vtEngineDetections;

    // Explanations & Verdict
    QStringList riskFindings;
    QStringList securityStrengths;
    QString summaryVerdict;

    bool canConvertToVulnerability() const {
        return level != ThreatLevel::Safe;
    }
};

class FileScanner : public QObject {
    Q_OBJECT

public:
    explicit FileScanner(QObject *parent = nullptr);
    ~FileScanner() override = default;

    /**
     * @brief Initiates an asynchronous local static + VirusTotal v3 file scan.
     * @param filePath Local path to the file to inspect.
     * @param vtApiKey VirusTotal API key (looks up SHA-256 first, uploads if unknown).
     * @param isArabic Whether report strings should be formatted in Arabic.
     */
    void analyzeFile(const QString &filePath, const QString &vtApiKey = "", bool isArabic = false);

signals:
    void progressUpdated(int percentage, const QString &stepDescription);
    void analysisFinished(const FileScanReport &report);
    void analysisError(const QString &errorMessage);

private slots:
    void onNetworkReplyFinished(QNetworkReply *reply);
    void pollAnalysisStatus();

private:
    enum class ScanState {
        Idle,
        LookingUpHash,
        RequestingUploadUrl,
        UploadingFile,
        PollingAnalysis
    };

    QString trText(const QString &en, const QString &ar) const;
    bool computeHashesAndMagic(FileScanReport &report, QString &errorOut);
    void performStaticInspection(FileScanReport &report);
    void calculateSafetyScore(FileScanReport &report);

    void lookupFileHash(const QString &sha256);
    void requestLargeUploadUrl();
    void uploadFileToEndpoint(const QString &endpointUrl);
    void parseVirusTotalAttributes(const QJsonObject &attributes);

    QNetworkAccessManager *m_netManager = nullptr;
    FileScanReport m_currentReport;
    QString m_apiKey;
    QString m_analysisId;
    ScanState m_state = ScanState::Idle;
    int m_pollAttempts = 0;
    bool m_isArabic = false;
};

} // namespace CyberGuard

#include "UrlScanner.h"
#include <QHostAddress>
#include <QRegularExpression>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QByteArray>
#include <QSslConfiguration>
#include <algorithm>

namespace CyberGuard {

UrlScanner::UrlScanner(QObject *parent)
    : QObject(parent), m_netManager(new QNetworkAccessManager(this)) {
    connect(m_netManager, &QNetworkAccessManager::finished, this, &UrlScanner::onNetworkReplyFinished);
}

QString UrlScanner::trText(const QString &en, const QString &ar) const {
    return m_isArabic ? ar : en;
}

void UrlScanner::analyzeUrl(const QString &urlString, const QString &vtApiKey, bool isArabic) {
    m_isArabic = isArabic;
    QString cleanUrl = urlString.trimmed();
    if (cleanUrl.isEmpty()) {
        emit analysisError(trText(
            "Please provide a valid URL to scan.",
            "يرجى إدخال رابط صحيح للفحص."));
        return;
    }

    if (!cleanUrl.startsWith("http://", Qt::CaseInsensitive) &&
        !cleanUrl.startsWith("https://", Qt::CaseInsensitive)) {
        cleanUrl = "https://" + cleanUrl;
    }

    m_currentReport = UrlScanReport();
    m_currentReport.rawUrl = cleanUrl;
    m_currentReport.parsedUrl = QUrl::fromUserInput(cleanUrl);
    m_apiKey = vtApiKey.trimmed();
    m_waitingForVirusTotal = false;

    if (!m_currentReport.parsedUrl.isValid()) {
        emit analysisError(trText(
            "Malformed URL structure. Please enter a valid web address.",
            "بنية الرابط غير صالحة. يرجى إدخال عنوان ويب صحيح."));
        return;
    }

    emit progressUpdated(20, trText(
        "Executing deep heuristic and structural inspection...",
        "جاري تنفيذ الفحص التحليلي والهيكلي العميق للرابط..."));
    performHeuristicAnalysis(m_currentReport);

    emit progressUpdated(45, trText(
        "Probing remote host security headers and SSL status...",
        "جاري فحص ترويسات الأمان وحالة شهادة SSL للخادم..."));
    QNetworkRequest request(m_currentReport.parsedUrl);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);
    request.setHeader(QNetworkRequest::UserAgentHeader, "CyberGuard-ThreatScanner/1.0");

    // Perform light HTTP HEAD probe
    m_netManager->head(request);
}

void UrlScanner::performHeuristicAnalysis(UrlScanReport &report) {
    const QUrl &url = report.parsedUrl;
    QString host = url.host().toLower();
    QString path = url.path().toLower();

    // 1. Protocol Verification
    if (url.scheme().toLower() == "https") {
        report.usesHttps = true;
        report.securityStrengths.append(trText(
            "Encrypted HTTPS protocol in use (data in transit is secure).",
            "يستخدم بروتوكول HTTPS المشفر (البيانات المنقولة مؤمنة)."));
    } else {
        report.usesHttps = false;
        report.riskFindings.append(trText(
            "Insecure plain HTTP protocol (vulnerable to Man-in-the-Middle eavesdropping and payload tampering).",
            "بروتوكول HTTP غير مشفر (عرضة للتنصت وهجمات الوسيط وتعديل البيانات)."));
    }

    // 2. Direct IP Address Host (Common indicator of C2 server or raw phishing node)
    QHostAddress ipCheck;
    if (ipCheck.setAddress(host)) {
        report.isDirectIpAddress = true;
        report.riskFindings.append(trText(
            QString("Host is a raw numerical IP address (%1) rather than a legitimate registered domain.").arg(host),
            QString("المضيف عبارة عن عنوان IP رقمي مباشر (%1) وليس اسم نطاق مسجل موثوق.").arg(host)));
    } else {
        report.securityStrengths.append(trText(
            "Host is resolved through a registered domain name.",
            "المضيف مرتبط باسم نطاق مسجل."));
    }

    // 3. Dangerous File Download Extension in URL
    static const QStringList dangerousExts = {
        ".exe", ".scr", ".bat", ".cmd", ".vbs", ".msi", ".ps1", ".jar", ".apk", ".pif", ".hta"
    };
    for (const QString &ext : dangerousExts) {
        if (path.endsWith(ext) || url.query().contains(ext)) {
            report.hasDangerousDownloadExtension = true;
            report.riskFindings.append(trText(
                QString("Direct link to executable file with dangerous extension '%1' (high malware infection risk).").arg(ext),
                QString("رابط مباشر لملف تنفيذي ذي امتداد خطير '%1' (مخاطر عالية للإصابة بالبرمجيات الخبيثة).").arg(ext)));
            break;
        }
    }

    // 4. Phishing & Deception Keyword Heuristics
    static const QStringList phishingKeywords = {
        "login-verify", "bank-secure", "update-password", "account-alert",
        "free-gift", "crypto-airdrop", "metamask-auth", "paypal-security",
        "billing-update", "urgent-notice", "bonus-spin", "win-iphone"
    };
    for (const QString &kw : phishingKeywords) {
        if (host.contains(kw) || path.contains(kw)) {
            report.hasPhishingPatterns = true;
            report.riskFindings.append(trText(
                QString("Deceptive phishing pattern detected containing suspicious keyword: '%1'.").arg(kw),
                QString("تم اكتشاف نمط تصيد احتيالي يحتوي على كلمة مشبوهة: '%1'.").arg(kw)));
            break;
        }
    }

    // 5. Excessive Subdomain Depth (e.g. secure.login.bank.update.example.xyz)
    if (host.count('.') >= 4) {
        report.riskFindings.append(trText(
            "Excessive subdomain nesting detected (often used to obscure destination domains).",
            "تم رصد تداخل مفرط في النطاقات الفرعية (يُستخدم غالباً لإخفاء الوجهة الحقيقية)."));
    }
}

void UrlScanner::onNetworkReplyFinished(QNetworkReply *reply) {
    reply->deleteLater();

    if (m_waitingForVirusTotal) {
        // Parse VirusTotal response
        QByteArray data = reply->readAll();
        QJsonDocument doc = QJsonDocument::fromJson(data);
        if (!doc.isNull() && doc.isObject()) {
            QJsonObject root = doc.object();
            QJsonObject dataObj = root["data"].toObject();
            QJsonObject attributes = dataObj["attributes"].toObject();
            QJsonObject stats = attributes["last_analysis_stats"].toObject();

            int maliciousCount = stats["malicious"].toInt();
            int suspiciousCount = stats["suspicious"].toInt();
            int harmlessCount = stats["harmless"].toInt();

            m_currentReport.vtMaliciousCount = maliciousCount;
            m_currentReport.vtSuspiciousCount = suspiciousCount;

            if (maliciousCount > 0) {
                m_currentReport.riskFindings.prepend(trText(
                    QString("VirusTotal Alert: Flagged by %1 antivirus engines as MALICIOUS!").arg(maliciousCount),
                    QString("تنبيه VirusTotal: تم تصنيف الرابط كبرمجية خبيثة بواسطة %1 محرك فحص!").arg(maliciousCount)));
            } else if (suspiciousCount > 0) {
                m_currentReport.riskFindings.prepend(trText(
                    QString("VirusTotal Notice: Flagged by %1 engines as SUSPICIOUS.").arg(suspiciousCount),
                    QString("ملاحظة VirusTotal: تم تصنيف الرابط كمشبوه بواسطة %1 محرك فحص.").arg(suspiciousCount)));
            } else if (harmlessCount > 0) {
                m_currentReport.securityStrengths.append(trText(
                    QString("VirusTotal verified clean by %1 security vendors.").arg(harmlessCount),
                    QString("تم التحقق من سلامة الرابط عبر VirusTotal بواسطة %1 مزود أمان.").arg(harmlessCount)));
            }
        }

        emit progressUpdated(100, trText("Scan finalized!", "اكتمل الفحص بالكامل!"));
        calculateSafetyScore(m_currentReport);
        emit analysisFinished(m_currentReport);
        return;
    }

    // Process HTTP HEAD response
    emit progressUpdated(70, trText(
        "Analyzing server security headers and HTTP responses...",
        "جاري تحليل ترويسات أمان الخادم واستجابات HTTP..."));
    m_currentReport.httpStatusCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    m_currentReport.serverHeader = reply->rawHeader("Server");

    // Check Security Headers
    if (reply->hasRawHeader("Strict-Transport-Security")) {
        m_currentReport.hasHstsHeader = true;
        m_currentReport.securityStrengths.append(trText(
            "HSTS (HTTP Strict Transport Security) is active.",
            "ترويسة HSTS (فرض النقل الآمن المشفر) مفعلة."));
    } else if (m_currentReport.usesHttps) {
        m_currentReport.riskFindings.append(trText(
            "Missing HSTS header (allows potential downgrade attacks).",
            "ترويسة HSTS مفقودة (قد يسمح بهجمات خفض مستوى التشفير)."));
    }

    if (reply->hasRawHeader("Content-Security-Policy")) {
        m_currentReport.hasCspHeader = true;
        m_currentReport.securityStrengths.append(trText(
            "Content-Security-Policy (CSP) header is configured (defends against XSS).",
            "ترويسة سياسة أمان المحتوى (CSP) مضبوطة (تحمي من هجمات XSS)."));
    } else {
        m_currentReport.riskFindings.append(trText(
            "Missing Content-Security-Policy header.",
            "ترويسة سياسة أمان المحتوى (CSP) غير موجودة."));
    }

    if (reply->hasRawHeader("X-Frame-Options")) {
        m_currentReport.hasXFrameOptions = true;
        m_currentReport.securityStrengths.append(trText(
            "X-Frame-Options header present (clickjacking protection).",
            "ترويسة X-Frame-Options موجودة (حماية من هجمات النقر الخادع)."));
    }

    if (reply->error() != QNetworkReply::NoError && reply->error() != QNetworkReply::OperationCanceledError) {
        if (reply->error() == QNetworkReply::SslHandshakeFailedError) {
            m_currentReport.sslHandshakeFailed = true;
            m_currentReport.riskFindings.append(trText(
                "SSL/TLS handshake failed: invalid or self-signed certificate detected.",
                "فشل تفاوض SSL/TLS: تم رصد شهادة أمان غير صالحة أو موقعة ذاتياً."));
        }
    }

    // Optional VirusTotal Query
    if (!m_apiKey.isEmpty()) {
        emit progressUpdated(85, trText(
            "Querying VirusTotal global threat intelligence database...",
            "جاري الاستعلام من قاعدة بيانات التهديدات العالمية VirusTotal..."));
        queryVirusTotal(m_currentReport.rawUrl, m_apiKey);
        return;
    }

    emit progressUpdated(100, trText("Scan completed successfully!", "تم إكمال الفحص بنجاح!"));
    calculateSafetyScore(m_currentReport);
    emit analysisFinished(m_currentReport);
}

void UrlScanner::queryVirusTotal(const QString &url, const QString &apiKey) {
    m_waitingForVirusTotal = true;

    // VirusTotal v3 URL ID is base64 of the URL without padding
    QByteArray b64 = url.toUtf8().toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    QString vtEndpoint = QString("https://www.virustotal.com/api/v3/urls/%1").arg(QString::fromUtf8(b64));

    QNetworkRequest request(vtEndpoint);
    request.setRawHeader("x-apikey", apiKey.toUtf8());
    request.setHeader(QNetworkRequest::UserAgentHeader, "CyberGuard-Platform");

    m_netManager->get(request);
}

void UrlScanner::calculateSafetyScore(UrlScanReport &report) {
    int score = 100;

    if (!report.usesHttps) score -= 30;
    if (report.isDirectIpAddress) score -= 35;
    if (report.hasDangerousDownloadExtension) score -= 50;
    if (report.hasPhishingPatterns) score -= 45;
    if (!report.hasHstsHeader && report.usesHttps) score -= 10;
    if (!report.hasCspHeader) score -= 10;
    if (!report.hasXFrameOptions) score -= 5;
    if (report.vtMaliciousCount > 0) score -= 60;
    if (report.vtSuspiciousCount > 0) score -= 30;
    if (report.sslHandshakeFailed) score -= 40;

    score = std::clamp(score, 0, 100);
    report.safetyScore = score;

    if (score >= 75) {
        report.level = ThreatLevel::Safe;
        report.summaryVerdict = trText(
            "SAFE & SECURE: This website passes standard security checks and appears safe for device browsing.",
            "آمن وموثوق: يجتاز هذا الموقع فحوصات الأمان القياسية ويبدو آمناً للتصفح.");
    } else if (score >= 45) {
        report.level = ThreatLevel::Suspicious;
        report.summaryVerdict = trText(
            "SUSPICIOUS / LOW SECURITY: The site exhibits security weaknesses or questionable patterns. Proceed with caution.",
            "مشبوه / أمان منخفض: يُظهر الموقع نقاط ضعف أمنية أو أنماطاً مثيرة للشك. يرجى توخي الحذر.");
    } else {
        report.level = ThreatLevel::Malicious;
        report.summaryVerdict = trText(
            "DANGEROUS / HIGH RISK: This website poses direct malware, phishing, or device infection threats! Do NOT visit or download files.",
            "خطير / عالي المخاطر: يشكل هذا الموقع تهديداً مباشراً بالبرمجيات الخبيثة أو التصيد الاحتيالي! لا تقم بزيارته أو تحميل ملفات منه.");
    }
}

} // namespace CyberGuard

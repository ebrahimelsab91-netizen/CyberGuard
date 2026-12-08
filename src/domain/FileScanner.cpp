#include "FileScanner.h"
#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QHttpMultiPart>
#include <QHttpPart>
#include <QJsonArray>
#include <QJsonDocument>
#include <QTimer>
#include <algorithm>

namespace CyberGuard {

namespace {
constexpr qint64 VT_DIRECT_UPLOAD_LIMIT = 32LL * 1024LL * 1024LL;      // 32 MB
constexpr qint64 VT_MAX_FILE_LIMIT = 650LL * 1024LL * 1024LL;          // 650 MB
constexpr int VT_MAX_POLL_ATTEMPTS = 25;
constexpr int VT_POLL_INTERVAL_MS = 3000;
} // namespace

FileScanner::FileScanner(QObject *parent)
    : QObject(parent), m_netManager(new QNetworkAccessManager(this)) {
    connect(m_netManager, &QNetworkAccessManager::finished, this, &FileScanner::onNetworkReplyFinished);
}

QString FileScanner::trText(const QString &en, const QString &ar) const {
    return m_isArabic ? ar : en;
}

void FileScanner::analyzeFile(const QString &filePath, const QString &vtApiKey, bool isArabic) {
    m_isArabic = isArabic;
    m_apiKey = vtApiKey.trimmed();
    m_analysisId.clear();
    m_pollAttempts = 0;
    m_state = ScanState::Idle;

    QString cleanPath = filePath.trimmed();
    QFileInfo fi(cleanPath);
    if (cleanPath.isEmpty() || !fi.exists() || !fi.isFile()) {
        emit analysisError(trText(
            "Please select an existing valid file to scan.",
            "يرجى اختيار ملف صحيح وموجود للفحص."));
        return;
    }

    m_currentReport = FileScanReport();
    m_currentReport.filePath = fi.absoluteFilePath();
    m_currentReport.fileName = fi.fileName();
    m_currentReport.fileSizeBytes = fi.size();

    emit progressUpdated(15, trText(
        "Computing cryptographic hashes (MD5 & SHA-256)...",
        "جاري حساب البصمات التشفيرية للملف (MD5 و SHA-256)..."));

    QString hashErr;
    if (!computeHashesAndMagic(m_currentReport, hashErr)) {
        emit analysisError(hashErr);
        return;
    }

    emit progressUpdated(35, trText(
        "Performing local static & magic-byte inspection...",
        "جاري تنفيذ الفحص المحلي وبنية البايتات الأولية (Magic Bytes)..."));
    performStaticInspection(m_currentReport);

    if (m_apiKey.isEmpty()) {
        m_currentReport.riskFindings.append(trText(
            "VirusTotal API key not provided — local static inspection only.",
            "لم يتم إدخال مفتاح VirusTotal API — تم الاكتفاء بالفحص المحلي فقط."));
        emit progressUpdated(100, trText("Local file scan completed!", "اكتمل الفحص المحلي للملف!"));
        calculateSafetyScore(m_currentReport);
        emit analysisFinished(m_currentReport);
        return;
    }

    emit progressUpdated(55, trText(
        "Checking file SHA-256 hash against VirusTotal database...",
        "جاري البحث ببصمة SHA-256 في قاعدة بيانات VirusTotal..."));
    lookupFileHash(m_currentReport.sha256Hash);
}

bool FileScanner::computeHashesAndMagic(FileScanReport &report, QString &errorOut) {
    QFile file(report.filePath);
    if (!file.open(QIODevice::ReadOnly)) {
        errorOut = trText(
            "Cannot open the selected file for reading. Check permissions or if it is locked.",
            "تعذر فتح الملف المحدد للقراءة. تحقق من الصلاحيات أو أنه غير مستخدم.");
        return false;
    }

    QCryptographicHash md5(QCryptographicHash::Md5);
    QCryptographicHash sha256(QCryptographicHash::Sha256);

    QByteArray magicBytes;
    constexpr qint64 chunkSize = 64 * 1024;
    while (!file.atEnd()) {
        QByteArray chunk = file.read(chunkSize);
        if (magicBytes.isEmpty()) {
            magicBytes = chunk.left(16);
        }
        md5.addData(chunk);
        sha256.addData(chunk);
    }

    report.md5Hash = QString::fromLatin1(md5.result().toHex());
    report.sha256Hash = QString::fromLatin1(sha256.result().toHex());

    // Identify binary/container type via Magic Bytes
    if (magicBytes.startsWith("MZ")) {
        report.detectedMagicType = "Windows PE Executable (MZ)";
    } else if (magicBytes.startsWith("\x7F""ELF")) {
        report.detectedMagicType = "Linux ELF Executable";
    } else if (magicBytes.startsWith("%PDF")) {
        report.detectedMagicType = "PDF Document";
    } else if (magicBytes.startsWith("PK\x03\x04") || magicBytes.startsWith("PK\x05\x06")) {
        report.detectedMagicType = "ZIP / Office / JAR / APK Archive";
    } else if (magicBytes.startsWith("\x89PNG\r\n\x1A\n")) {
        report.detectedMagicType = "PNG Image";
    } else if (magicBytes.startsWith("\xFF\xD8\xFF")) {
        report.detectedMagicType = "JPEG Image";
    } else if (magicBytes.startsWith("GIF8")) {
        report.detectedMagicType = "GIF Image";
    } else if (magicBytes.startsWith("Rar!")) {
        report.detectedMagicType = "RAR Archive";
    } else if (magicBytes.startsWith(QByteArray::fromHex("377ABCAF271C"))) {
        report.detectedMagicType = "7-Zip Archive";
    } else if (magicBytes.startsWith("#!")) {
        report.detectedMagicType = "Executable Script (#!)";
    } else {
        report.detectedMagicType = trText("Generic / Plain Data", "بيانات عامة / نصية");
    }

    return true;
}

void FileScanner::performStaticInspection(FileScanReport &report) {
    const QString lowerName = report.fileName.toLower();
    QFileInfo fi(report.filePath);
    const QString ext = fi.suffix().toLower();

    static const QStringList dangerousExts = {
        "exe", "dll", "scr", "bat", "cmd", "vbs", "vbe", "msi",
        "ps1", "jar", "apk", "pif", "hta", "js", "jse", "wsf", "lnk", "iso", "com"
    };
    if (dangerousExts.contains(ext)) {
        report.hasDangerousExtension = true;
        report.riskFindings.append(trText(
            QString("File has an executable or script extension '.%1' (requires trusted verification before running).").arg(ext),
            QString("الملف يحمل امتداداً تنفيذياً أو نصياً خطيراً '.%1' (يتطلب التحقق قبل التشغيل).").arg(ext)));
    } else {
        report.securityStrengths.append(trText(
            QString("Non-executable file extension '.%1'.").arg(ext.isEmpty() ? "(none)" : ext),
            QString("امتداد الملف '.%1' غير تنفيذي.").arg(ext.isEmpty() ? "(بدون)" : ext)));
    }

    // Double extension masquerading check (e.g. invoice.pdf.exe)
    static const QStringList decoyExts = {
        ".pdf.", ".doc.", ".docx.", ".xls.", ".xlsx.", ".jpg.", ".jpeg.", ".png.", ".txt.", ".mp4."
    };
    if (report.hasDangerousExtension) {
        for (const QString &decoy : decoyExts) {
            if (lowerName.contains(decoy)) {
                report.hasDoubleExtension = true;
                report.riskFindings.append(trText(
                    QString("Double-extension spoofing detected in '%1' (classic malware disguise technique).").arg(report.fileName),
                    QString("تم اكتشاف خداع الامتداد المزدوج في '%1' (أسلوب شائع لتمويه البرمجيات الخبيثة).").arg(report.fileName)));
                break;
            }
        }
    }

    // Magic-byte vs Extension Spoofing Check
    static const QStringList peAllowedExts = {"exe", "dll", "sys", "scr", "cpl", "ocx", "drv", "efi", "msi"};
    if (report.detectedMagicType.startsWith("Windows PE") && !peAllowedExts.contains(ext)) {
        report.hasExtensionMismatch = true;
        report.riskFindings.append(trText(
            QString("Extension spoofing! File header is a Windows PE executable (MZ), disguised as '.%1'.").arg(ext),
            QString("انتحال امتداد! رأس الملف عبارة عن برنامج تنفيذي (MZ) مموه بامتداد '.%1'.").arg(ext)));
    } else if (report.detectedMagicType.startsWith("Linux ELF") && !ext.isEmpty() && ext != "elf" && ext != "so" && ext != "bin") {
        report.hasExtensionMismatch = true;
        report.riskFindings.append(trText(
            QString("Extension spoofing! File header is a Linux ELF binary disguised as '.%1'.").arg(ext),
            QString("انتحال امتداد! رأس الملف عبارة عن ملف تنفيذي (ELF) مموه بامتداد '.%1'.").arg(ext)));
    }
}

void FileScanner::lookupFileHash(const QString &sha256) {
    m_state = ScanState::LookingUpHash;
    QNetworkRequest request(QUrl(QString("https://www.virustotal.com/api/v3/files/%1").arg(sha256)));
    request.setRawHeader("x-apikey", m_apiKey.toUtf8());
    request.setHeader(QNetworkRequest::UserAgentHeader, "CyberGuard-Platform");
    m_netManager->get(request);
}

void FileScanner::requestLargeUploadUrl() {
    m_state = ScanState::RequestingUploadUrl;
    QNetworkRequest request(QUrl("https://www.virustotal.com/api/v3/files/upload_url"));
    request.setRawHeader("x-apikey", m_apiKey.toUtf8());
    request.setHeader(QNetworkRequest::UserAgentHeader, "CyberGuard-Platform");
    m_netManager->get(request);
}

void FileScanner::uploadFileToEndpoint(const QString &endpointUrl) {
    auto *file = new QFile(m_currentReport.filePath);
    if (!file->open(QIODevice::ReadOnly)) {
        delete file;
        m_state = ScanState::Idle;
        m_currentReport.riskFindings.append(trText(
            "Failed to open file for VirusTotal upload.",
            "تعذر فتح الملف لرفعه إلى VirusTotal."));
        calculateSafetyScore(m_currentReport);
        emit analysisFinished(m_currentReport);
        return;
    }

    m_state = ScanState::UploadingFile;
    auto *multiPart = new QHttpMultiPart(QHttpMultiPart::FormDataType);
    file->setParent(multiPart);

    QHttpPart filePart;
    filePart.setHeader(QNetworkRequest::ContentTypeHeader, QVariant("application/octet-stream"));
    const QString escapedName = m_currentReport.fileName.toUtf8().replace('"', '_');
    filePart.setHeader(QNetworkRequest::ContentDispositionHeader,
                       QVariant(QString("form-data; name=\"file\"; filename=\"%1\"").arg(escapedName)));
    filePart.setBodyDevice(file);
    multiPart->append(filePart);

    QNetworkRequest request{QUrl(endpointUrl)};
    request.setRawHeader("x-apikey", m_apiKey.toUtf8());
    request.setHeader(QNetworkRequest::UserAgentHeader, "CyberGuard-Platform");

    QNetworkReply *reply = m_netManager->post(request, multiPart);
    multiPart->setParent(reply);
}

void FileScanner::pollAnalysisStatus() {
    if (m_analysisId.isEmpty()) return;
    m_state = ScanState::PollingAnalysis;
    QNetworkRequest request(QUrl(QString("https://www.virustotal.com/api/v3/analyses/%1").arg(m_analysisId)));
    request.setRawHeader("x-apikey", m_apiKey.toUtf8());
    request.setHeader(QNetworkRequest::UserAgentHeader, "CyberGuard-Platform");
    m_netManager->get(request);
}

void FileScanner::parseVirusTotalAttributes(const QJsonObject &attributes) {
    m_currentReport.vtChecked = true;

    QJsonObject stats = attributes.contains("last_analysis_stats")
        ? attributes["last_analysis_stats"].toObject()
        : attributes["stats"].toObject();

    const int malicious = stats["malicious"].toInt();
    const int suspicious = stats["suspicious"].toInt();
    const int harmless = stats["harmless"].toInt();
    const int undetected = stats["undetected"].toInt();

    m_currentReport.vtMaliciousCount = malicious;
    m_currentReport.vtSuspiciousCount = suspicious;
    m_currentReport.vtHarmlessCount = harmless;
    m_currentReport.vtUndetectedCount = undetected;

    QJsonObject threatClass = attributes["popular_threat_classification"].toObject();
    m_currentReport.vtSuggestedThreatLabel = threatClass["suggested_threat_label"].toString();

    QJsonObject results = attributes.contains("last_analysis_results")
        ? attributes["last_analysis_results"].toObject()
        : attributes["results"].toObject();

    for (auto it = results.constBegin(); it != results.constEnd(); ++it) {
        QJsonObject engineObj = it.value().toObject();
        QString category = engineObj["category"].toString();
        if (category == "malicious" || category == "suspicious") {
            QString engineName = engineObj["engine_name"].toString();
            if (engineName.isEmpty()) engineName = it.key();
            QString resultName = engineObj["result"].toString();
            if (resultName.isEmpty()) resultName = category;
            m_currentReport.vtEngineDetections.append(QString("%1: %2").arg(engineName, resultName));
            if (m_currentReport.vtEngineDetections.size() >= 15) break;
        }
    }

    const int totalScanned = malicious + suspicious + harmless + undetected;
    if (malicious > 0) {
        m_currentReport.riskFindings.prepend(trText(
            QString("VirusTotal Alert: Flagged as MALICIOUS by %1 / %2 security engines!").arg(malicious).arg(totalScanned),
            QString("تنبيه VirusTotal: تم تصنيف الملف كبرمجية خبيثة بواسطة %1 من أصل %2 محرك فحص!").arg(malicious).arg(totalScanned)));
    } else if (suspicious > 0) {
        m_currentReport.riskFindings.prepend(trText(
            QString("VirusTotal Notice: Flagged as SUSPICIOUS by %1 / %2 security engines.").arg(suspicious).arg(totalScanned),
            QString("ملاحظة VirusTotal: تم تصنيف الملف كمشبوه بواسطة %1 من أصل %2 محرك فحص.").arg(suspicious).arg(totalScanned)));
    } else if (totalScanned > 0) {
        m_currentReport.securityStrengths.prepend(trText(
            QString("VirusTotal Clean: 0 detections across %1 antivirus engines.").arg(totalScanned),
            QString("نتيجة VirusTotal نظيفة: 0 تهديدات عبر %1 محرك مكافحة فيروسات.").arg(totalScanned)));
    }
}

void FileScanner::onNetworkReplyFinished(QNetworkReply *reply) {
    reply->deleteLater();

    const int statusCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const QByteArray body = reply->readAll();

    // Handle HTTP 404 on hash lookup -> file is unknown to VT, upload it!
    if (m_state == ScanState::LookingUpHash && statusCode == 404) {
        if (m_currentReport.fileSizeBytes == 0) {
            m_state = ScanState::Idle;
            m_currentReport.riskFindings.append(trText(
                "File is empty (0 bytes) and has no prior record in VirusTotal.",
                "الملف فارغ (0 بايت) ولا يوجد له سجل سابق في VirusTotal."));
            emit progressUpdated(100, trText("Scan completed!", "اكتمل الفحص!"));
            calculateSafetyScore(m_currentReport);
            emit analysisFinished(m_currentReport);
            return;
        }

        if (m_currentReport.fileSizeBytes > VT_MAX_FILE_LIMIT) {
            m_state = ScanState::Idle;
            m_currentReport.riskFindings.append(trText(
                "File exceeds VirusTotal's 650 MB upload limit (hash not found in VT database).",
                "حجم الملف يتجاوز الحد الأقصى للرفع في VirusTotal (650 ميجابايت) ولم يُعثر على بصمته."));
            emit progressUpdated(100, trText("Local scan completed!", "اكتمل الفحص المحلي!"));
            calculateSafetyScore(m_currentReport);
            emit analysisFinished(m_currentReport);
            return;
        }

        if (m_currentReport.fileSizeBytes <= VT_DIRECT_UPLOAD_LIMIT) {
            emit progressUpdated(68, trText(
                "Hash not in VirusTotal cache — uploading file for deep multi-engine scan...",
                "الملف غير مفحوص مسبقاً في VirusTotal — جاري رفع الملف للفحص الشامل..."));
            uploadFileToEndpoint("https://www.virustotal.com/api/v3/files");
        } else {
            emit progressUpdated(64, trText(
                "Large file (>32 MB) — requesting VirusTotal upload URL...",
                "ملف كبير (>32 ميجابايت) — جاري طلب رابط رفع مخصص من VirusTotal..."));
            requestLargeUploadUrl();
        }
        return;
    }

    // Handle API auth / quota / network failures gracefully
    if (reply->error() != QNetworkReply::NoError) {
        m_state = ScanState::Idle;
        QString apiErrMsg;
        if (statusCode == 401 || statusCode == 403) {
            apiErrMsg = trText(
                "VirusTotal API authentication failed (HTTP 401/403). Please verify your API key.",
                "فشل التحقق من مفتاح VirusTotal API (رمز 401/403). يرجى التأكد من صحة المفتاح.");
        } else if (statusCode == 429) {
            apiErrMsg = trText(
                "VirusTotal API rate limit exceeded (HTTP 429). Wait a minute and retry.",
                "تم تجاوز الحد المسموح لطلبات VirusTotal API (رمز 429). انتظر دقيقة وحاول مجدداً.");
        } else {
            apiErrMsg = trText(
                QString("VirusTotal request failed (%1). Showing local inspection results only.").arg(reply->errorString()),
                QString("تعذر الاتصال بخدمة VirusTotal (%1). تم عرض نتائج الفحص المحلي فقط.").arg(reply->errorString()));
        }
        m_currentReport.riskFindings.append(apiErrMsg);
        emit progressUpdated(100, trText("Local scan completed (VT unavailable).", "اكتمل الفحص المحلي (تعذر VirusTotal)."));
        calculateSafetyScore(m_currentReport);
        emit analysisFinished(m_currentReport);
        return;
    }

    QJsonDocument doc = QJsonDocument::fromJson(body);
    if (doc.isNull() || !doc.isObject()) {
        m_state = ScanState::Idle;
        m_currentReport.riskFindings.append(trText(
            "Unexpected response format from VirusTotal API.",
            "تنسيق استجابة غير متوقع من واجهة VirusTotal."));
        calculateSafetyScore(m_currentReport);
        emit analysisFinished(m_currentReport);
        return;
    }

    QJsonObject root = doc.object();

    if (m_state == ScanState::LookingUpHash) {
        m_state = ScanState::Idle;
        QJsonObject attributes = root["data"].toObject()["attributes"].toObject();
        parseVirusTotalAttributes(attributes);
        emit progressUpdated(100, trText("VirusTotal file scan completed!", "اكتمل فحص الملف عبر VirusTotal!"));
        calculateSafetyScore(m_currentReport);
        emit analysisFinished(m_currentReport);
        return;
    }

    if (m_state == ScanState::RequestingUploadUrl) {
        QString uploadUrl = root["data"].toString();
        if (uploadUrl.isEmpty()) {
            m_state = ScanState::Idle;
            m_currentReport.riskFindings.append(trText(
                "VirusTotal did not return a valid large-file upload URL.",
                "لم يرجع VirusTotal رابط رفع صالح للملف الكبير."));
            calculateSafetyScore(m_currentReport);
            emit analysisFinished(m_currentReport);
            return;
        }
        emit progressUpdated(70, trText(
            "Uploading file to VirusTotal...",
            "جاري رفع الملف إلى VirusTotal..."));
        uploadFileToEndpoint(uploadUrl);
        return;
    }

    if (m_state == ScanState::UploadingFile) {
        m_analysisId = root["data"].toObject()["id"].toString();
        m_currentReport.vtUploaded = true;
        if (m_analysisId.isEmpty()) {
            m_state = ScanState::Idle;
            m_currentReport.riskFindings.append(trText(
                "File uploaded, but VirusTotal did not return an analysis ID.",
                "تم رفع الملف ولكن لم يتم استلام معرف التحليل من VirusTotal."));
            calculateSafetyScore(m_currentReport);
            emit analysisFinished(m_currentReport);
            return;
        }

        m_pollAttempts = 1;
        emit progressUpdated(78, trText(
            "File uploaded! Waiting for VirusTotal engines to finish scanning...",
            "تم رفع الملف! بانتظار انتهاء محركات VirusTotal من الفحص..."));
        QTimer::singleShot(VT_POLL_INTERVAL_MS, this, &FileScanner::pollAnalysisStatus);
        return;
    }

    if (m_state == ScanState::PollingAnalysis) {
        QJsonObject attributes = root["data"].toObject()["attributes"].toObject();
        QString status = attributes["status"].toString();

        if (status == "completed") {
            m_state = ScanState::Idle;
            parseVirusTotalAttributes(attributes);
            emit progressUpdated(100, trText("VirusTotal file scan completed!", "اكتمل فحص الملف عبر VirusTotal!"));
            calculateSafetyScore(m_currentReport);
            emit analysisFinished(m_currentReport);
            return;
        }

        if (m_pollAttempts < VT_MAX_POLL_ATTEMPTS) {
            ++m_pollAttempts;
            int pct = std::min(95, 78 + m_pollAttempts);
            emit progressUpdated(pct, trText(
                QString("VirusTotal analysis in progress (%1/%2)...").arg(m_pollAttempts).arg(VT_MAX_POLL_ATTEMPTS),
                QString("جاري التحليل في VirusTotal (%1/%2)...").arg(m_pollAttempts).arg(VT_MAX_POLL_ATTEMPTS)));
            QTimer::singleShot(VT_POLL_INTERVAL_MS, this, &FileScanner::pollAnalysisStatus);
            return;
        }

        m_state = ScanState::Idle;
        m_currentReport.riskFindings.append(trText(
            "VirusTotal analysis is still queued on their servers. Re-scan shortly to fetch cached results via SHA-256.",
            "لا يزال تحليل VirusTotal في قائمة الانتظار. أعد الفحص بعد لحظات لجلب النتيجة عبر بصمة SHA-256."));
        emit progressUpdated(100, trText("Scan timed out waiting for VT queue.", "انتهى وقت انتظار نتيجة VirusTotal."));
        calculateSafetyScore(m_currentReport);
        emit analysisFinished(m_currentReport);
    }
}

void FileScanner::calculateSafetyScore(FileScanReport &report) {
    int score = 100;

    if (report.vtMaliciousCount >= 5) {
        score -= 80;
    } else if (report.vtMaliciousCount > 0) {
        score -= (45 + report.vtMaliciousCount * 8);
    }

    if (report.vtSuspiciousCount > 0) {
        score -= std::min(40, report.vtSuspiciousCount * 12);
    }

    if (report.hasExtensionMismatch) score -= 55;
    if (report.hasDoubleExtension) score -= 40;
    if (report.hasDangerousExtension) {
        score -= report.vtChecked ? 15 : 30;
    }

    score = std::clamp(score, 0, 100);
    report.safetyScore = score;

    if (score >= 75) {
        report.level = ThreatLevel::Safe;
        report.summaryVerdict = trText(
            "SAFE & CLEAN: No active malware threats detected in this file.",
            "آمن ونظيف: لم يتم رصد برمجيات خبيثة أو تهديدات نشطة في هذا الملف.");
    } else if (score >= 45) {
        report.level = ThreatLevel::Suspicious;
        report.summaryVerdict = trText(
            "SUSPICIOUS / CAUTION: Suspicious attributes or unverified executable characteristics detected. Do not run blindly.",
            "مشبوه / تحذير: تم رصد خصائص مشبوهة أو امتداد تنفيذي غير موثوق. لا تقم بتشغيله دون تحقق.");
    } else {
        report.level = ThreatLevel::Malicious;
        report.summaryVerdict = trText(
            "DANGEROUS / MALWARE DETECTED: High-confidence threat indicators or multiple antivirus detections! Quarantine or delete immediately.",
            "خطير / برمجية خبيثة: مؤشرات تهديد مؤكدة أو اكتشافات من محركات الفحص! يجب عزل الملف أو حذفه فوراً.");
    }
}

} // namespace CyberGuard

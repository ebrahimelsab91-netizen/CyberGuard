#include "DeviceScanner.h"
#include <QCryptographicHash>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QSet>

namespace CyberGuard {

DeviceScanWorker::DeviceScanWorker(const QStringList &targetDirs, bool isArabic, QObject *parent)
    : QObject(parent), m_targetDirs(targetDirs), m_isArabic(isArabic) {}

QString DeviceScanWorker::trText(const QString &en, const QString &ar) const {
    return m_isArabic ? ar : en;
}

void DeviceScanWorker::startScan() {
    int filesScanned = 0;
    int threatsFound = 0;
    QSet<QString> seenPaths;

    for (const QString &dirPath : m_targetDirs) {
        if (m_cancelled.load()) break;
        if (dirPath.trimmed().isEmpty() || !QDir(dirPath).exists()) continue;

        QDirIterator it(dirPath, QDir::Files | QDir::NoSymLinks | QDir::Hidden, QDirIterator::Subdirectories);
        while (it.hasNext()) {
            if (m_cancelled.load()) break;

            const QString filePath = it.next();
            const QString lowerPath = filePath.toLower();

            // Skip noisy dev/IDE/browser cache & installed app trees to prevent false positives and keep scans fast
            if (lowerPath.contains("/.git/") || lowerPath.contains("\\.git\\") ||
                lowerPath.contains("/node_modules/") || lowerPath.contains("\\node_modules\\") ||
                lowerPath.contains("\\windows\\winsxs\\") ||
                lowerPath.contains("\\microsoft vs code\\") || lowerPath.contains("/microsoft vs code/") ||
                lowerPath.contains("\\.vscode\\extensions\\") || lowerPath.contains("/.vscode/extensions/")) {
                continue;
            }

            if (seenPaths.contains(lowerPath)) continue;
            seenPaths.insert(lowerPath);

            ++filesScanned;
            if (filesScanned == 1 || filesScanned % 25 == 0) {
                emit progressUpdated(filesScanned, threatsFound, filePath);
            }

            DeviceThreatFinding finding;
            if (inspectFile(filePath, finding)) {
                ++threatsFound;
                emit threatDetected(finding);
                emit progressUpdated(filesScanned, threatsFound, filePath);
            }
        }
    }

    emit scanFinished(filesScanned, threatsFound, m_cancelled.load());
}

QString DeviceScanWorker::computeSha256(const QString &filePath) const {
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly)) return QString();

    QCryptographicHash sha(QCryptographicHash::Sha256);
    constexpr qint64 chunkSize = 64 * 1024;
    while (!file.atEnd()) {
        if (m_cancelled.load()) return QString();
        sha.addData(file.read(chunkSize));
    }
    return QString::fromLatin1(sha.result().toHex());
}

bool DeviceScanWorker::inspectFile(const QString &filePath, DeviceThreatFinding &outFinding) const {
    QFileInfo fi(filePath);
    const QString fileName = fi.fileName();
    const QString lowerName = fileName.toLower();
    const QString ext = fi.suffix().toLower();
    const QString lowerPath = filePath.toLower();

    outFinding = DeviceThreatFinding();
    outFinding.filePath = fi.absoluteFilePath();
    outFinding.fileName = fileName;
    outFinding.fileSizeBytes = fi.size();

    if (fi.size() <= 0) return false;

    static const QStringList dangerousExts = {
        "exe", "dll", "scr", "bat", "cmd", "vbs", "vbe", "msi",
        "ps1", "jar", "apk", "pif", "hta", "js", "jse", "wsf", "com"
    };
    static const QStringList scriptExts = {
        "ps1", "bat", "cmd", "vbs", "vbe", "hta", "jse", "wsf"
    };
    static const QStringList decoyExts = {
        ".pdf.", ".doc.", ".docx.", ".xls.", ".xlsx.", ".jpg.", ".jpeg.", ".png.", ".txt.", ".mp4.", ".zip."
    };
    static const QStringList spoofedDocMediaExts = {
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
        "jpg", "jpeg", "png", "gif", "bmp", "webp", "svg", "ico",
        "mp3", "mp4", "avi", "mkv", "mov", "wav",
        "zip", "rar", "7z", "tar", "gz"
    };

    // 1. Double-Extension Masquerading Check (e.g. invoice.pdf.exe)
    if (dangerousExts.contains(ext)) {
        for (const QString &decoy : decoyExts) {
            if (lowerName.contains(decoy)) {
                outFinding.riskLevel = ThreatLevel::Malicious;
                outFinding.detectionName = "Trojan:Masquerade/DoubleExtension";
                outFinding.reason = trText(
                    QString("Double-extension disguise detected ('%1') — common malware trick.").arg(fileName),
                    QString("تم اكتشاف خداع الامتداد المزدوج ('%1') — أسلوب شائع لإخفاء البرمجيات الخبيثة.").arg(fileName));
                outFinding.sha256Hash = computeSha256(filePath);
                return true;
            }
        }
    }

    // Read first 64 KB for header & signature inspection
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly)) return false;
    const QByteArray head = file.read(64 * 1024);
    file.close();

    // 2. EICAR Standard Antivirus Test Signature
    static const QByteArray eicarSig = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    if (head.contains(eicarSig)) {
        outFinding.riskLevel = ThreatLevel::Malicious;
        outFinding.detectionName = "EICAR-Test-File (Standard AV Test)";
        outFinding.reason = trText(
            "Matched standard EICAR antivirus test signature.",
            "تطابق مع بصمة اختبار مكافحة الفيروسات القياسية EICAR.");
        outFinding.sha256Hash = computeSha256(filePath);
        return true;
    }

    // 3. Magic-Byte Extension Spoofing (Executable disguised as document, image, media, or archive)
    if (head.startsWith("MZ") && spoofedDocMediaExts.contains(ext)) {
        outFinding.riskLevel = ThreatLevel::Malicious;
        outFinding.detectionName = "Heuristic:PE-Extension-Spoof";
        outFinding.reason = trText(
            QString("Windows PE executable (MZ header) disguised with '.%1' extension.").arg(ext),
            QString("ملف تنفيذي (رأس MZ) مموه بامتداد غير تنفيذي '.%1'.").arg(ext));
        outFinding.sha256Hash = computeSha256(filePath);
        return true;
    }

    if (head.startsWith("\x7F""ELF") && spoofedDocMediaExts.contains(ext)) {
        outFinding.riskLevel = ThreatLevel::Malicious;
        outFinding.detectionName = "Heuristic:ELF-Extension-Spoof";
        outFinding.reason = trText(
            QString("Linux ELF executable disguised with '.%1' extension.").arg(ext),
            QString("ملف تنفيذي (ELF) مموه بامتداد '.%1'.").arg(ext));
        outFinding.sha256Hash = computeSha256(filePath);
        return true;
    }

    // 4. Malicious Script Content Patterns
    if (scriptExts.contains(ext)) {
        const QByteArray lowerHead = head.toLower();
        struct SigPattern { const char *needle; const char *label; };
        static const SigPattern patterns[] = {
            {"powershell -enc", "Downloader/EncodedPowerShell"},
            {"-encodedcommand", "EncodedPowerShellPayload"},
            {"invoke-expression", "ObfuscatedPowerShell(IEX)"},
            {"downloadstring(", "RemotePayloadDownloader"},
            {"certutil -urlcache", "LOLBin:CertutilDownloader"},
            {"bitsadmin /transfer", "LOLBin:BitsadminDownloader"},
            {"wscript.shell", "WScriptExecutionDropper"},
            {"mshta http", "RemoteHTAExecution"},
            {"currentversion\\run", "RegistryStartupPersistence"}
        };
        for (const auto &p : patterns) {
            if (lowerHead.contains(p.needle)) {
                outFinding.riskLevel = ThreatLevel::Malicious;
                outFinding.detectionName = QString("Script:%1").arg(p.label);
                outFinding.reason = trText(
                    QString("Suspicious script behavior detected (%1).").arg(p.label),
                    QString("تم رصد نمط برمجي خطير داخل السكربت (%1).").arg(p.label));
                outFinding.sha256Hash = computeSha256(filePath);
                return true;
            }
        }
    }

    // 5. High-Risk Executable / Script in Startup or Temp Directories
    const bool inStartup = lowerPath.contains("start menu\\programs\\startup") || lowerPath.contains("start menu/programs/startup");
    const bool inTemp = lowerPath.contains("\\appdata\\local\\temp\\") || lowerPath.contains("/appdata/local/temp/");
    if ((inStartup || inTemp) && (dangerousExts.contains(ext) || ext == "lnk")) {
        outFinding.riskLevel = ThreatLevel::Suspicious;
        outFinding.detectionName = inStartup ? "Persistence:StartupExecutable" : "Suspicious:TempExecutable";
        outFinding.reason = inStartup
            ? trText("Executable/script located in Windows Startup folder (persistence risk).",
                     "ملف تنفيذي أو سكربت موجود داخل مجلد بدء التشغيل (Startup) — خطر تشغيل تلقائي.")
            : trText("Executable/script located inside Windows Temp folder.",
                     "ملف تنفيذي أو سكربت موجود داخل مجلد الملفات المؤقتة (Temp).");
        outFinding.sha256Hash = computeSha256(filePath);
        return true;
    }

    return false;
}

} // namespace CyberGuard

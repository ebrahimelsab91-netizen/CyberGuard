#include "UrlScannerDialog.h"
#include "LanguageManager.h"
#include "../domain/VulnerabilityEngine.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QMessageBox>
#include <QFrame>
#include <QSettings>
#include <QFileDialog>
#include <QFileInfo>
#include <QDateTime>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QMimeData>
#include <QUrl>

namespace CyberGuard {

UrlScannerDialog::UrlScannerDialog(QWidget *parent)
    : QDialog(parent),
      m_scanner(new UrlScanner(this)),
      m_fileScanner(new FileScanner(this)) {
    resize(820, 680);
    setAcceptDrops(true);

    setupUi();
    applyTheme();
    setLanguage(LanguageManager::instance().isArabic());

    connect(m_scanner, &UrlScanner::progressUpdated, this, &UrlScannerDialog::onScanProgress);
    connect(m_scanner, &UrlScanner::analysisFinished, this, &UrlScannerDialog::onScanCompleted);
    connect(m_scanner, &UrlScanner::analysisError, this, &UrlScannerDialog::onScanError);

    connect(m_fileScanner, &FileScanner::progressUpdated, this, &UrlScannerDialog::onScanProgress);
    connect(m_fileScanner, &FileScanner::analysisFinished, this, &UrlScannerDialog::onFileScanCompleted);
    connect(m_fileScanner, &FileScanner::analysisError, this, &UrlScannerDialog::onScanError);
}

QString UrlScannerDialog::trText(const QString &en, const QString &ar) const {
    return m_isArabic ? ar : en;
}

void UrlScannerDialog::setActiveTab(ScanMode mode) {
    if (m_modeTabs) {
        m_modeTabs->setCurrentIndex(static_cast<int>(mode));
    }
}

void UrlScannerDialog::scanLocalFile(const QString &filePath) {
    setActiveTab(ScanMode::File);
    if (m_filePathInput) {
        m_filePathInput->setText(filePath);
    }
    onStartFileScanClicked();
}

void UrlScannerDialog::setupUi() {
    auto *mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(20, 20, 20, 20);
    mainLayout->setSpacing(12);

    // Header
    auto *headerLayout = new QVBoxLayout();
    headerLayout->setSpacing(4);
    m_titleLabel = new QLabel(this);
    m_titleLabel->setObjectName("dlgTitle");
    m_subtitleLabel = new QLabel(this);
    m_subtitleLabel->setObjectName("dlgSub");
    headerLayout->addWidget(m_titleLabel);
    headerLayout->addWidget(m_subtitleLabel);
    mainLayout->addLayout(headerLayout);

    // Scanner Mode Tabs (URL Scanner & File Scanner)
    m_modeTabs = new QTabWidget(this);
    m_modeTabs->setObjectName("scannerTabs");

    // --- Tab 1: URL Scanner ---
    auto *urlTab = new QWidget(this);
    auto *urlTabLayout = new QVBoxLayout(urlTab);
    urlTabLayout->setContentsMargins(14, 14, 14, 14);
    urlTabLayout->setSpacing(10);

    auto *urlRow = new QHBoxLayout();
    m_urlInput = new QLineEdit(urlTab);
    m_btnScan = new QPushButton(urlTab);
    m_btnScan->setObjectName("btnPrimary");
    m_btnScan->setCursor(Qt::PointingHandCursor);
    urlRow->addWidget(m_urlInput, 4);
    urlRow->addWidget(m_btnScan, 1);
    urlTabLayout->addLayout(urlRow);

    auto *presetRow = new QHBoxLayout();
    m_lblPresets = new QLabel(urlTab);
    m_lblPresets->setStyleSheet("color: #7f93aa; font-size: 11px;");
    m_btnSafe = new QPushButton(urlTab);
    m_btnSafe->setObjectName("btnSmall");
    m_btnSafe->setCursor(Qt::PointingHandCursor);
    m_btnDanger = new QPushButton(urlTab);
    m_btnDanger->setObjectName("btnSmallDanger");
    m_btnDanger->setCursor(Qt::PointingHandCursor);

    presetRow->addWidget(m_lblPresets);
    presetRow->addWidget(m_btnSafe);
    presetRow->addWidget(m_btnDanger);
    presetRow->addStretch();
    urlTabLayout->addLayout(presetRow);

    m_modeTabs->addTab(urlTab, "URL Scanner");

    // --- Tab 2: File Scanner (VirusTotal + Static Inspection) ---
    auto *fileTab = new QWidget(this);
    auto *fileTabLayout = new QVBoxLayout(fileTab);
    fileTabLayout->setContentsMargins(14, 14, 14, 14);
    fileTabLayout->setSpacing(10);

    auto *fileRow = new QHBoxLayout();
    m_filePathInput = new QLineEdit(fileTab);
    m_btnBrowseFile = new QPushButton(fileTab);
    m_btnBrowseFile->setObjectName("btnSecondary");
    m_btnBrowseFile->setCursor(Qt::PointingHandCursor);
    m_btnScanFile = new QPushButton(fileTab);
    m_btnScanFile->setObjectName("btnPrimary");
    m_btnScanFile->setCursor(Qt::PointingHandCursor);

    fileRow->addWidget(m_filePathInput, 4);
    fileRow->addWidget(m_btnBrowseFile, 1);
    fileRow->addWidget(m_btnScanFile, 1);
    fileTabLayout->addLayout(fileRow);

    m_lblFileHint = new QLabel(fileTab);
    m_lblFileHint->setStyleSheet("color: #7f93aa; font-size: 11px;");
    m_lblFileHint->setWordWrap(true);
    fileTabLayout->addWidget(m_lblFileHint);

    m_modeTabs->addTab(fileTab, "File Scanner");
    mainLayout->addWidget(m_modeTabs);

    // Shared VirusTotal Key Card (Auto-saved & Remembered permanently)
    auto *vtCard = new QFrame(this);
    vtCard->setObjectName("cardFrame");
    auto *vtRow = new QHBoxLayout(vtCard);
    vtRow->setContentsMargins(12, 8, 12, 8);
    m_lblVt = new QLabel(vtCard);
    m_lblVt->setStyleSheet("color: #34d399; font-size: 11px; font-weight: bold;");
    m_apiKeyInput = new QLineEdit(vtCard);
    m_apiKeyInput->setEchoMode(QLineEdit::Password);

    QSettings settings("CyberGuard", "CyberGuard");
    QString savedKey = settings.value("virustotal_api_key", "").toString();
    m_apiKeyInput->setText(savedKey);

    connect(m_apiKeyInput, &QLineEdit::textChanged, [](const QString &newKey) {
        QSettings s("CyberGuard", "CyberGuard");
        s.setValue("virustotal_api_key", newKey.trimmed());
    });

    vtRow->addWidget(m_lblVt);
    vtRow->addWidget(m_apiKeyInput, 1);
    mainLayout->addWidget(vtCard);

    // Progress Bar
    m_progressBar = new QProgressBar(this);
    m_progressBar->setRange(0, 100);
    m_progressBar->setValue(0);
    m_progressBar->setVisible(false);
    m_statusLabel = new QLabel("", this);
    m_statusLabel->setStyleSheet("color: #00e5ff; font-weight: bold; font-size: 12px;");
    m_statusLabel->setVisible(false);
    mainLayout->addWidget(m_statusLabel);
    mainLayout->addWidget(m_progressBar);

    // Results Container
    m_resultsContainer = new QWidget(this);
    auto *resLayout = new QVBoxLayout(m_resultsContainer);
    resLayout->setContentsMargins(0, 0, 0, 0);
    resLayout->setSpacing(10);

    auto *badgeRow = new QHBoxLayout();
    m_verdictBadge = new QLabel(this);
    m_verdictBadge->setObjectName("verdictBadge");
    m_scoreLabel = new QLabel("", this);
    m_scoreLabel->setObjectName("scoreLabel");
    badgeRow->addWidget(m_verdictBadge, 3);
    badgeRow->addWidget(m_scoreLabel, 1);
    resLayout->addLayout(badgeRow);

    m_detailsBrowser = new QTextBrowser(this);
    m_detailsBrowser->setOpenExternalLinks(false);
    resLayout->addWidget(m_detailsBrowser);

    // Bottom Action Row
    auto *bottomRow = new QHBoxLayout();
    m_btnRegisterThreat = new QPushButton(this);
    m_btnRegisterThreat->setObjectName("btnRegister");
    m_btnRegisterThreat->setCursor(Qt::PointingHandCursor);
    m_btnRegisterThreat->setEnabled(false);

    m_btnClose = new QPushButton(this);
    m_btnClose->setObjectName("btnSecondary");
    m_btnClose->setCursor(Qt::PointingHandCursor);

    bottomRow->addWidget(m_btnRegisterThreat, 2);
    bottomRow->addStretch(1);
    bottomRow->addWidget(m_btnClose, 1);
    resLayout->addLayout(bottomRow);

    mainLayout->addWidget(m_resultsContainer, 1);

    // Connections
    connect(m_btnScan, &QPushButton::clicked, this, &UrlScannerDialog::onStartScanClicked);
    connect(m_urlInput, &QLineEdit::returnPressed, this, &UrlScannerDialog::onStartScanClicked);
    connect(m_btnBrowseFile, &QPushButton::clicked, this, &UrlScannerDialog::onBrowseFileClicked);
    connect(m_btnScanFile, &QPushButton::clicked, this, &UrlScannerDialog::onStartFileScanClicked);
    connect(m_filePathInput, &QLineEdit::returnPressed, this, &UrlScannerDialog::onStartFileScanClicked);
    connect(m_btnSafe, &QPushButton::clicked, this, &UrlScannerDialog::onSampleSafeClicked);
    connect(m_btnDanger, &QPushButton::clicked, this, &UrlScannerDialog::onSampleDangerousClicked);
    connect(m_btnRegisterThreat, &QPushButton::clicked, this, &UrlScannerDialog::onRegisterThreatClicked);
    connect(m_btnClose, &QPushButton::clicked, this, &QDialog::accept);
}

void UrlScannerDialog::setLanguage(bool isArabic) {
    m_isArabic = isArabic;
    setLayoutDirection(isArabic ? Qt::RightToLeft : Qt::LeftToRight);

    setWindowTitle(trText(
        "CyberGuard - Threat Scanner (URL & File VirusTotal Inspector)",
        "CyberGuard - فاحص التهديدات (فحص الروابط والملفات عبر VirusTotal)"));

    m_titleLabel->setText(trText(
        "URL & File Threat Security Scanner",
        "فاحص الروابط والملفات الأمني"));

    m_subtitleLabel->setText(trText(
        "Inspect URLs and local files using heuristic analysis, magic bytes, SHA-256 hashing, and VirusTotal v3 multi-engine scanning.",
        "تحليل الروابط والملفات المحلية عبر الفحص التحليلي، البايتات الأولية، بصمة SHA-256، ومحركات VirusTotal المتعددة."));

    m_modeTabs->setTabText(0, trText("🌐 URL Scanner", "🌐 فحص الروابط"));
    m_modeTabs->setTabText(1, trText("📁 File Scanner (VirusTotal)", "📁 فحص الملفات (VirusTotal)"));

    m_urlInput->setPlaceholderText(trText(
        "Enter target URL e.g. https://example.com or http://192.168.1.1/update.exe",
        "أدخل الرابط المستهدف مثال: https://example.com أو http://192.168.1.1/update.exe"));

    m_btnScan->setText(trText("Scan Website", "فحص الموقع"));
    m_lblPresets->setText(trText("Quick Test Presets:", "نماذج اختبار سريعة:"));
    m_btnSafe->setText(trText("Clean Site (github.com)", "موقع آمن (github.com)"));
    m_btnDanger->setText(trText("Suspicious Phishing / Direct IP Link", "رابط تصيد مشبوه / IP مباشر"));

    m_filePathInput->setPlaceholderText(trText(
        "Choose a local file to scan (.exe, .pdf, .zip, .apk, script, etc.)...",
        "اختر ملفاً من جهازك لفحصه (.exe, .pdf, .zip, .apk, ... إلخ)..."));
    m_btnBrowseFile->setText(trText("Browse...", "استعراض..."));
    m_btnScanFile->setText(trText("Scan File", "فحص الملف"));
    m_lblFileHint->setText(trText(
        "Tip: Drag & drop any file here, or click Browse. Computes SHA-256 & MD5 locally, checks Magic Bytes, looks up the hash on VirusTotal, and uploads if unknown (up to 650 MB).",
        "تلميح: يمكنك سحب وإفلات أي ملف هنا مباشرة، أو الضغط على استعراض. يحسب البصمات محلياً، يكشف انتحال الامتداد، ويفحصه عبر VirusTotal."));

    m_lblVt->setText(trText("VirusTotal API Key (Saved):", "مفتاح VirusTotal API (محفوظ):"));
    m_apiKeyInput->setPlaceholderText(trText(
        "Paste your free VirusTotal API key (auto-saved)",
        "الصق مفتاح VirusTotal API المجاني (يُحفظ تلقائياً)"));

    m_btnRegisterThreat->setText(trText(
        "🛡️ Register as Vulnerability in CyberGuard Platform",
        "🛡️ تسجيل التهديد كثغرة أمنية في منصة CyberGuard"));
    m_btnClose->setText(trText("Close", "إغلاق"));

    if (!m_hasReport) {
        m_verdictBadge->setText(trText("Awaiting Scan...", "بانتظار بدء الفحص..."));
        m_verdictBadge->setStyleSheet("background-color: #151f30; color: #94a3b8; font-weight: bold; font-size: 15px; padding: 10px; border-radius: 6px;");
    } else if (m_lastScanIsFile) {
        renderFileReport(m_lastFileReport);
    } else {
        renderReport(m_lastReport);
    }
}

void UrlScannerDialog::onSampleSafeClicked() {
    m_urlInput->setText("https://github.com");
    onStartScanClicked();
}

void UrlScannerDialog::onSampleDangerousClicked() {
    m_urlInput->setText("http://192.168.10.45/bank-security-login-verify.exe");
    onStartScanClicked();
}

void UrlScannerDialog::onStartScanClicked() {
    QString url = m_urlInput->text().trimmed();
    if (url.isEmpty()) {
        QMessageBox::warning(this,
            trText("Input Required", "مطلوب إدخال"),
            trText("Please enter a website URL to scan.", "يرجى إدخال رابط الموقع المراد فحصه."));
        return;
    }

    m_btnScan->setEnabled(false);
    m_btnScanFile->setEnabled(false);
    m_progressBar->setVisible(true);
    m_progressBar->setValue(5);
    m_statusLabel->setVisible(true);
    m_statusLabel->setText(trText(
        "Initializing network socket and security modules...",
        "جاري تهيئة الاتصال الشبكي ووحدات الفحص الأمني..."));
    m_btnRegisterThreat->setEnabled(false);

    m_scanner->analyzeUrl(url, m_apiKeyInput->text().trimmed(), m_isArabic);
}

void UrlScannerDialog::onBrowseFileClicked() {
    QString selected = QFileDialog::getOpenFileName(
        this,
        trText("Select File to Scan with VirusTotal", "اختر ملفاً لفحصه عبر VirusTotal"),
        QString(),
        trText("All Files (*.*)", "جميع الملفات (*.*)")
    );
    if (!selected.isEmpty()) {
        m_filePathInput->setText(selected);
    }
}

void UrlScannerDialog::onStartFileScanClicked() {
    QString path = m_filePathInput->text().trimmed();
    if (path.isEmpty()) {
        onBrowseFileClicked();
        path = m_filePathInput->text().trimmed();
        if (path.isEmpty()) return;
    }

    QFileInfo fi(path);
    if (!fi.exists() || !fi.isFile()) {
        QMessageBox::warning(this,
            trText("Invalid File", "ملف غير صالح"),
            trText("The specified file does not exist.", "الملف المحدد غير موجود."));
        return;
    }

    m_btnScan->setEnabled(false);
    m_btnScanFile->setEnabled(false);
    m_progressBar->setVisible(true);
    m_progressBar->setValue(5);
    m_statusLabel->setVisible(true);
    m_statusLabel->setText(trText(
        "Reading file and preparing hash & VirusTotal inspection...",
        "جاري قراءة الملف وتجهيز فحص البصمة و VirusTotal..."));
    m_btnRegisterThreat->setEnabled(false);

    m_fileScanner->analyzeFile(path, m_apiKeyInput->text().trimmed(), m_isArabic);
}

void UrlScannerDialog::onScanProgress(int percent, const QString &status) {
    m_progressBar->setValue(percent);
    m_statusLabel->setText(status);
}

void UrlScannerDialog::onScanCompleted(const UrlScanReport &report) {
    m_lastReport = report;
    m_lastScanIsFile = false;
    m_hasReport = true;
    m_btnScan->setEnabled(true);
    m_btnScanFile->setEnabled(true);
    m_progressBar->setVisible(false);
    m_statusLabel->setVisible(false);

    renderReport(report);
}

void UrlScannerDialog::onFileScanCompleted(const FileScanReport &report) {
    m_lastFileReport = report;
    m_lastScanIsFile = true;
    m_hasReport = true;
    m_btnScan->setEnabled(true);
    m_btnScanFile->setEnabled(true);
    m_progressBar->setVisible(false);
    m_statusLabel->setVisible(false);

    renderFileReport(report);
}

QString UrlScannerDialog::formatFileSize(qint64 bytes) const {
    if (bytes < 1024) return QString("%1 B").arg(bytes);
    if (bytes < 1024 * 1024) return QString("%1 KB (%2 B)").arg(QString::number(bytes / 1024.0, 'f', 1)).arg(bytes);
    return QString("%1 MB (%2 B)").arg(QString::number(bytes / (1024.0 * 1024.0), 'f', 2)).arg(bytes);
}

void UrlScannerDialog::renderReport(const UrlScanReport &report) {
    if (report.level == ThreatLevel::Safe) {
        m_verdictBadge->setText(trText("SAFE & SECURE (Low Risk)", "آمن وموثوق (مخاطر منخفضة)"));
        m_verdictBadge->setStyleSheet("background-color: #064e3b; color: #34d399; font-weight: bold; font-size: 16px; padding: 10px; border-radius: 6px;");
        m_scoreLabel->setText(trText(QString("Score: %1 / 100"), QString("درجة الأمان: %1 / 100")).arg(report.safetyScore));
        m_scoreLabel->setStyleSheet("color: #34d399; font-size: 18px; font-weight: bold;");
        m_btnRegisterThreat->setEnabled(false);
    } else if (report.level == ThreatLevel::Suspicious) {
        m_verdictBadge->setText(trText("SUSPICIOUS (Weaknesses Detected)", "مشبوه (تم رصد نقاط ضعف)"));
        m_verdictBadge->setStyleSheet("background-color: #78350f; color: #fbbf24; font-weight: bold; font-size: 16px; padding: 10px; border-radius: 6px;");
        m_scoreLabel->setText(trText(QString("Score: %1 / 100"), QString("درجة الأمان: %1 / 100")).arg(report.safetyScore));
        m_scoreLabel->setStyleSheet("color: #fbbf24; font-size: 18px; font-weight: bold;");
        m_btnRegisterThreat->setEnabled(true);
    } else {
        m_verdictBadge->setText(trText("DANGEROUS / MALICIOUS THREAT!", "خطير / تهديد ضار!"));
        m_verdictBadge->setStyleSheet("background-color: #7f1d1d; color: #f87171; font-weight: bold; font-size: 16px; padding: 10px; border-radius: 6px;");
        m_scoreLabel->setText(trText(QString("Score: %1 / 100"), QString("درجة الأمان: %1 / 100")).arg(report.safetyScore));
        m_scoreLabel->setStyleSheet("color: #f87171; font-size: 18px; font-weight: bold;");
        m_btnRegisterThreat->setEnabled(true);
    }

    QString dirAttr = m_isArabic ? "dir='rtl'" : "dir='ltr'";
    QString html = QString("<html %1><body %1 style='font-family: Segoe UI, sans-serif; color: #e0e6ed; line-height: 1.6;'>").arg(dirAttr);
    html += QString("<p><b>%1</b> <code dir='ltr' style='color: #00e5ff;'>%2</code></p>")
        .arg(trText("Scanned URL:", "الرابط المفحوص:"), report.rawUrl.toHtmlEscaped());
    html += QString("<p style='font-size: 13px;'>%1</p>").arg(report.summaryVerdict);

    if (!report.riskFindings.isEmpty()) {
        html += QString("<h4 style='color: #f87171; margin-bottom: 4px;'>%1</h4><ul>")
            .arg(trText("Identified Threat & Risk Indicators:", "مؤشرات التهديد والمخاطر المكتشفة:"));
        for (const QString &risk : report.riskFindings) {
            html += QString("<li style='margin-bottom: 4px; color: #fca5a5;'>%1</li>").arg(risk.toHtmlEscaped());
        }
        html += "</ul>";
    }

    if (!report.securityStrengths.isEmpty()) {
        html += QString("<h4 style='color: #34d399; margin-bottom: 4px;'>%1</h4><ul>")
            .arg(trText("🛡️ Verified Defensive Capabilities:", "🛡️ القدرات الدفاعية التي تم التحقق منها:"));
        for (const QString &strength : report.securityStrengths) {
            html += QString("<li style='margin-bottom: 4px; color: #6ee7b7;'>%1</li>").arg(strength.toHtmlEscaped());
        }
        html += "</ul>";
    }

    html += "</body></html>";
    m_detailsBrowser->setHtml(html);
}

void UrlScannerDialog::renderFileReport(const FileScanReport &report) {
    if (report.level == ThreatLevel::Safe) {
        m_verdictBadge->setText(trText("FILE CLEAN & SAFE (Low Risk)", "الملف نظيف وآمن (مخاطر منخفضة)"));
        m_verdictBadge->setStyleSheet("background-color: #064e3b; color: #34d399; font-weight: bold; font-size: 16px; padding: 10px; border-radius: 6px;");
        m_scoreLabel->setText(trText(QString("Score: %1 / 100"), QString("درجة الأمان: %1 / 100")).arg(report.safetyScore));
        m_scoreLabel->setStyleSheet("color: #34d399; font-size: 18px; font-weight: bold;");
        m_btnRegisterThreat->setEnabled(false);
    } else if (report.level == ThreatLevel::Suspicious) {
        m_verdictBadge->setText(trText("SUSPICIOUS FILE (Caution Advised)", "ملف مشبوه (يرجى الحذر)"));
        m_verdictBadge->setStyleSheet("background-color: #78350f; color: #fbbf24; font-weight: bold; font-size: 16px; padding: 10px; border-radius: 6px;");
        m_scoreLabel->setText(trText(QString("Score: %1 / 100"), QString("درجة الأمان: %1 / 100")).arg(report.safetyScore));
        m_scoreLabel->setStyleSheet("color: #fbbf24; font-size: 18px; font-weight: bold;");
        m_btnRegisterThreat->setEnabled(true);
    } else {
        m_verdictBadge->setText(trText("MALICIOUS FILE DETECTED!", "تم اكتشاف ملف خبيث!"));
        m_verdictBadge->setStyleSheet("background-color: #7f1d1d; color: #f87171; font-weight: bold; font-size: 16px; padding: 10px; border-radius: 6px;");
        m_scoreLabel->setText(trText(QString("Score: %1 / 100"), QString("درجة الأمان: %1 / 100")).arg(report.safetyScore));
        m_scoreLabel->setStyleSheet("color: #f87171; font-size: 18px; font-weight: bold;");
        m_btnRegisterThreat->setEnabled(true);
    }

    QString dirAttr = m_isArabic ? "dir='rtl'" : "dir='ltr'";
    QString html = QString("<html %1><body %1 style='font-family: Segoe UI, sans-serif; color: #e0e6ed; line-height: 1.6;'>").arg(dirAttr);

    html += "<div style='background:#151f30;padding:10px;border-radius:6px;border:1px solid #24344d;margin-bottom:10px;'>";
    html += QString("<div><b>%1</b> <code dir='ltr' style='color:#00e5ff;'>%2</code></div>")
        .arg(trText("File Name:", "اسم الملف:"), report.fileName.toHtmlEscaped());
    html += QString("<div><b>%1</b> <span dir='ltr'>%2</span> &nbsp;|&nbsp; <b>%3</b> <span dir='ltr' style='color:#38bdf8;'>%4</span></div>")
        .arg(trText("Size:", "الحجم:"), formatFileSize(report.fileSizeBytes),
             trText("Detected Type:", "النوع الفعلي (Magic Bytes):"), report.detectedMagicType.toHtmlEscaped());
    html += QString("<div><b>SHA-256:</b> <code dir='ltr' style='color:#94a3b8;font-size:11px;'>%1</code></div>")
        .arg(report.sha256Hash);
    html += QString("<div><b>MD5:</b> <code dir='ltr' style='color:#94a3b8;font-size:11px;'>%1</code></div>")
        .arg(report.md5Hash);
    html += "</div>";

    html += QString("<p style='font-size: 13px;'>%1</p>").arg(report.summaryVerdict);

    if (report.vtChecked) {
        const int totalEngines = report.vtMaliciousCount + report.vtSuspiciousCount + report.vtHarmlessCount + report.vtUndetectedCount;
        QString modeText = report.vtUploaded
            ? trText("Uploaded & scanned live", "تم رفعه وفحصه مباشرة")
            : trText("Matched instantly via SHA-256 cache", "تمت مطابقته فوراً عبر بصمة SHA-256");

        html += QString("<div style='background:#111a29;padding:10px;border-radius:6px;border:1px solid #1e3a5f;margin-bottom:10px;'>"
                        "<b style='color:#00e5ff;'>%1</b> (%2)<br/>"
                        "<span style='color:#f87171;font-weight:bold;'>%3: %4</span> &nbsp;|&nbsp; "
                        "<span style='color:#fbbf24;font-weight:bold;'>%5: %6</span> &nbsp;|&nbsp; "
                        "<span style='color:#34d399;font-weight:bold;'>%7: %8 / %9</span>")
            .arg(trText("VirusTotal Multi-Engine Summary", "ملخص محركات VirusTotal"),
                 modeText,
                 trText("Malicious", "خبيث"), QString::number(report.vtMaliciousCount),
                 trText("Suspicious", "مشبوه"), QString::number(report.vtSuspiciousCount),
                 trText("Clean / Undetected", "سليم / غير مصنف"),
                 QString::number(report.vtHarmlessCount + report.vtUndetectedCount),
                 QString::number(totalEngines));

        if (!report.vtSuggestedThreatLabel.isEmpty()) {
            html += QString("<br/><b>%1</b> <code dir='ltr' style='color:#fca5a5;'>%2</code>")
                .arg(trText("Threat Classification:", "تصنيف التهديد:"), report.vtSuggestedThreatLabel.toHtmlEscaped());
        }
        html += "</div>";

        if (!report.vtEngineDetections.isEmpty()) {
            html += QString("<h4 style='color: #f87171; margin-bottom: 4px;'>%1</h4><ul dir='ltr'>")
                .arg(trText("Antivirus Engine Detections:", "اكتشافات محركات مكافحة الفيروسات:"));
            for (const QString &det : report.vtEngineDetections) {
                html += QString("<li style='margin-bottom: 2px; color: #fca5a5;'><code>%1</code></li>").arg(det.toHtmlEscaped());
            }
            html += "</ul>";
        }
    }

    if (!report.riskFindings.isEmpty()) {
        html += QString("<h4 style='color: #f87171; margin-bottom: 4px;'>%1</h4><ul>")
            .arg(trText("Identified Threat & Risk Indicators:", "مؤشرات التهديد والمخاطر المكتشفة:"));
        for (const QString &risk : report.riskFindings) {
            html += QString("<li style='margin-bottom: 4px; color: #fca5a5;'>%1</li>").arg(risk.toHtmlEscaped());
        }
        html += "</ul>";
    }

    if (!report.securityStrengths.isEmpty()) {
        html += QString("<h4 style='color: #34d399; margin-bottom: 4px;'>%1</h4><ul>")
            .arg(trText("🛡️ Verified Safety Checks:", "🛡️ فحوصات السلامة المؤكدة:"));
        for (const QString &strength : report.securityStrengths) {
            html += QString("<li style='margin-bottom: 4px; color: #6ee7b7;'>%1</li>").arg(strength.toHtmlEscaped());
        }
        html += "</ul>";
    }

    html += "</body></html>";
    m_detailsBrowser->setHtml(html);
}

void UrlScannerDialog::onScanError(const QString &error) {
    m_btnScan->setEnabled(true);
    m_btnScanFile->setEnabled(true);
    m_progressBar->setVisible(false);
    m_statusLabel->setVisible(false);
    QMessageBox::critical(this, trText("Scan Failed", "فشل الفحص"), error);
}

void UrlScannerDialog::onRegisterThreatClicked() {
    if (m_lastScanIsFile) {
        if (!m_lastFileReport.canConvertToVulnerability()) return;

        Vulnerability v;
        v.id = VulnerabilityEngine::instance().generateUniqueVulnId("VULN-FILE-", 3001);
        v.title = trText(
            QString("Malicious File: %1").arg(m_lastFileReport.fileName),
            QString("ملف ضار: %1").arg(m_lastFileReport.fileName)).toStdString();

        QString desc = trText(
            QString("File: %1\nSHA-256: %2\nVT Detections: %3 malicious, %4 suspicious\nFindings: %5")
                .arg(m_lastFileReport.filePath, m_lastFileReport.sha256Hash)
                .arg(m_lastFileReport.vtMaliciousCount)
                .arg(m_lastFileReport.vtSuspiciousCount)
                .arg(m_lastFileReport.riskFindings.join("; ")),
            QString("الملف: %1\nSHA-256: %2\nاكتشافات VT: %3 خبيث، %4 مشبوه\nالمؤشرات: %5")
                .arg(m_lastFileReport.filePath, m_lastFileReport.sha256Hash)
                .arg(m_lastFileReport.vtMaliciousCount)
                .arg(m_lastFileReport.vtSuspiciousCount)
                .arg(m_lastFileReport.riskFindings.join("؛ ")));
        v.description = desc.toStdString();

        if (m_lastFileReport.level == ThreatLevel::Malicious) {
            v.severity = Severity::Critical;
            v.exposureScore = 5;
            v.exploitabilityScore = 5;
            v.slaDaysRemaining = 1;
        } else {
            v.severity = Severity::High;
            v.exposureScore = 4;
            v.exploitabilityScore = 3;
            v.slaDaysRemaining = 3;
        }

        v.status = Status::New;
        v.owner = "Endpoint SecOps";
        v.affectedAssetId = "ASSET-ENDPOINT-LOCAL";
        v.proof = QString("SHA256=%1 | %2").arg(m_lastFileReport.sha256Hash, m_lastFileReport.riskFindings.join(" | ")).toStdString();
        v.discoveredDate = QDate::currentDate().toString("yyyy-MM-dd").toStdString();
        v.targetRemediationDate = QDate::currentDate().addDays(v.slaDaysRemaining).toString("yyyy-MM-dd").toStdString();

        VulnerabilityEngine::instance().registerVulnerability(v);
        emit threatRegisteredAsVulnerability();
        m_btnRegisterThreat->setEnabled(false);

        QMessageBox::information(this,
            trText("File Threat Registered!", "تم تسجيل تهديد الملف!"),
            trText(
                QString("The suspicious/malicious file has been logged as incident %1 in the Binary Max-Heap & SQLite database!"),
                QString("تم تسجيل الملف المشبوه/الخبيث كثغرة برقم %1 في Binary Max-Heap وقاعدة البيانات SQLite!"))
            .arg(QString::fromStdString(v.id)));
        return;
    }

    if (!m_lastReport.canConvertToVulnerability()) return;

    Vulnerability v;
    v.id = VulnerabilityEngine::instance().generateUniqueVulnId("VULN-URL-", 2001);
    v.title = trText(
        QString("Web Threat: %1").arg(m_lastReport.parsedUrl.host()),
        QString("تهديد ويب: %1").arg(m_lastReport.parsedUrl.host())).toStdString();

    QString desc = trText(
        QString("Malicious/Suspicious URL: %1\nRisks: %2").arg(m_lastReport.rawUrl, m_lastReport.riskFindings.join("; ")),
        QString("رابط خطير/مشبوه: %1\nالمخاطر: %2").arg(m_lastReport.rawUrl, m_lastReport.riskFindings.join("؛ ")));
    v.description = desc.toStdString();

    if (m_lastReport.level == ThreatLevel::Malicious) {
        v.severity = Severity::Critical;
        v.exposureScore = 5;
        v.exploitabilityScore = 5;
        v.slaDaysRemaining = 1;
    } else {
        v.severity = Severity::High;
        v.exposureScore = 4;
        v.exploitabilityScore = 3;
        v.slaDaysRemaining = 3;
    }

    v.status = Status::New;
    v.owner = "Threat Intel Lead";
    v.affectedAssetId = "ASSET-WEB-EXTERNAL";
    v.proof = m_lastReport.riskFindings.join(" | ").toStdString();
    v.discoveredDate = QDate::currentDate().toString("yyyy-MM-dd").toStdString();
    v.targetRemediationDate = QDate::currentDate().addDays(v.slaDaysRemaining).toString("yyyy-MM-dd").toStdString();

    VulnerabilityEngine::instance().registerVulnerability(v);

    emit threatRegisteredAsVulnerability();
    m_btnRegisterThreat->setEnabled(false);

    QMessageBox::information(this,
        trText("Threat Registered!", "تم تسجيل التهديد!"),
        trText(
            QString("The dangerous URL has been converted into formal incident %1 and added to the Binary Max-Heap & SQLite database!"),
            QString("تم تحويل الرابط الخطير إلى بلاغ ثغرة رسمي برقم %1 وإضافته إلى Binary Max-Heap وقاعدة البيانات SQLite!"))
        .arg(QString::fromStdString(v.id)));
}

void UrlScannerDialog::dragEnterEvent(QDragEnterEvent *event) {
    if (event->mimeData()->hasUrls()) {
        for (const QUrl &u : event->mimeData()->urls()) {
            if (u.isLocalFile() && QFileInfo(u.toLocalFile()).isFile()) {
                event->acceptProposedAction();
                return;
            }
        }
    }
}

void UrlScannerDialog::dropEvent(QDropEvent *event) {
    for (const QUrl &u : event->mimeData()->urls()) {
        if (u.isLocalFile()) {
            QString localPath = u.toLocalFile();
            if (QFileInfo(localPath).isFile()) {
                setActiveTab(ScanMode::File);
                m_filePathInput->setText(localPath);
                event->acceptProposedAction();
                onStartFileScanClicked();
                return;
            }
        }
    }
}

void UrlScannerDialog::applyTheme() {
    setStyleSheet(
        "QDialog { background-color: #0d131f; color: #e0e6ed; font-family: 'Segoe UI', Arial, sans-serif; }"
        "#dlgTitle { font-size: 20px; font-weight: bold; color: #00e5ff; }"
        "#dlgSub { font-size: 12px; color: #8899ac; }"
        "#cardFrame { background-color: #131c2b; border: 1px solid #1f2d42; border-radius: 8px; }"
        "QTabWidget#scannerTabs::pane { background-color: #131c2b; border: 1px solid #1f2d42; border-radius: 8px; top: -1px; }"
        "QTabBar::tab { background-color: #0f1622; color: #94a3b8; border: 1px solid #1f2d42; border-bottom: none; border-top-left-radius: 6px; border-top-right-radius: 6px; padding: 8px 18px; font-weight: bold; font-size: 12px; margin-right: 4px; }"
        "QTabBar::tab:selected { background-color: #131c2b; color: #00e5ff; border-color: #00b4d8; }"
        "QTabBar::tab:hover:!selected { background-color: #172235; color: #e0e6ed; }"
        "QLineEdit { background-color: #0f1622; border: 1px solid #24344d; border-radius: 6px; padding: 8px 12px; color: #ffffff; font-size: 13px; }"
        "QLineEdit:focus { border: 1px solid #00e5ff; }"
        "QPushButton#btnPrimary { background-color: #00b4d8; color: #0b1320; font-weight: bold; border: none; border-radius: 6px; padding: 8px 16px; font-size: 13px; }"
        "QPushButton#btnPrimary:hover { background-color: #00e5ff; }"
        "QPushButton#btnPrimary:disabled { background-color: #1e3a4c; color: #64748b; }"
        "QPushButton#btnSecondary { background-color: #1b2638; color: #ccd6e0; border: 1px solid #2b3a50; border-radius: 6px; padding: 8px 16px; font-weight: bold; }"
        "QPushButton#btnSecondary:hover { background-color: #24334a; }"
        "QPushButton#btnRegister { background-color: #dc2626; color: #ffffff; font-weight: bold; border: none; border-radius: 6px; padding: 8px 16px; font-size: 13px; }"
        "QPushButton#btnRegister:hover { background-color: #ef4444; }"
        "QPushButton#btnRegister:disabled { background-color: #374151; color: #6b7280; }"
        "QPushButton#btnSmall { background-color: #162438; color: #38bdf8; border: 1px solid #0284c7; border-radius: 4px; padding: 3px 8px; font-size: 11px; }"
        "QPushButton#btnSmall:hover { background-color: #0284c7; color: #ffffff; }"
        "QPushButton#btnSmallDanger { background-color: #27161b; color: #f87171; border: 1px solid #b91c1c; border-radius: 4px; padding: 3px 8px; font-size: 11px; }"
        "QPushButton#btnSmallDanger:hover { background-color: #b91c1c; color: #ffffff; }"
        "QProgressBar { background-color: #121a27; border: 1px solid #1f2d42; border-radius: 4px; height: 8px; text-align: center; }"
        "QProgressBar::chunk { background-color: #00e5ff; border-radius: 3px; }"
        "QTextBrowser { background-color: #101725; border: 1px solid #1f2b3e; border-radius: 6px; padding: 12px; }"
    );
}

} // namespace CyberGuard

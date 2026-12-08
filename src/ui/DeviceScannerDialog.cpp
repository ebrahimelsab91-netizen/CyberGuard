#include "DeviceScannerDialog.h"
#include "LanguageManager.h"
#include "UrlScannerDialog.h"
#include "../domain/VulnerabilityEngine.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QFrame>
#include <QFileDialog>
#include <QStandardPaths>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMessageBox>
#include <QProcess>
#include <QCloseEvent>
#include <QDate>
#include <QDateTime>

namespace CyberGuard {

DeviceScannerDialog::DeviceScannerDialog(QWidget *parent)
    : QDialog(parent) {
    qRegisterMetaType<CyberGuard::DeviceThreatFinding>("CyberGuard::DeviceThreatFinding");
    resize(1020, 690);

    setupUi();
    applyTheme();
    setLanguage(LanguageManager::instance().isArabic());
    refreshQuarantineTable();
}

DeviceScannerDialog::~DeviceScannerDialog() {
    stopActiveScan();
}

void DeviceScannerDialog::closeEvent(QCloseEvent *event) {
    stopActiveScan();
    QDialog::closeEvent(event);
}

QString DeviceScannerDialog::trText(const QString &en, const QString &ar) const {
    return m_isArabic ? ar : en;
}

void DeviceScannerDialog::setupUi() {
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

    // Defender Safety Notice Banner
    m_safetyBanner = new QLabel(this);
    m_safetyBanner->setObjectName("safetyBanner");
    m_safetyBanner->setWordWrap(true);
    mainLayout->addWidget(m_safetyBanner);

    m_tabs = new QTabWidget(this);
    m_tabs->setObjectName("defenderTabs");

    // --- Tab 1: Device Scan ---
    auto *scanTab = new QWidget(this);
    auto *scanLayout = new QVBoxLayout(scanTab);
    scanLayout->setContentsMargins(12, 12, 12, 12);
    scanLayout->setSpacing(10);

    auto *controlsFrame = new QFrame(scanTab);
    controlsFrame->setObjectName("cardFrame");
    auto *controlsLayout = new QVBoxLayout(controlsFrame);
    controlsLayout->setSpacing(10);

    auto *btnRow = new QHBoxLayout();
    btnRow->setSpacing(10);

    m_btnQuickScan = new QPushButton(controlsFrame);
    m_btnQuickScan->setObjectName("btnPrimary");
    m_btnQuickScan->setCursor(Qt::PointingHandCursor);

    m_btnFolderScan = new QPushButton(controlsFrame);
    m_btnFolderScan->setObjectName("btnScanner");
    m_btnFolderScan->setCursor(Qt::PointingHandCursor);

    m_btnHomeScan = new QPushButton(controlsFrame);
    m_btnHomeScan->setObjectName("btnSecondary");
    m_btnHomeScan->setCursor(Qt::PointingHandCursor);

    m_btnStopScan = new QPushButton(controlsFrame);
    m_btnStopScan->setObjectName("btnDanger");
    m_btnStopScan->setCursor(Qt::PointingHandCursor);
    m_btnStopScan->setEnabled(false);

    btnRow->addWidget(m_btnQuickScan, 2);
    btnRow->addWidget(m_btnFolderScan, 2);
    btnRow->addWidget(m_btnHomeScan, 2);
    btnRow->addWidget(m_btnStopScan, 1);
    controlsLayout->addLayout(btnRow);

    m_statsLabel = new QLabel(controlsFrame);
    m_statsLabel->setStyleSheet("color: #00e5ff; font-weight: bold; font-size: 12px;");
    m_currentPathLabel = new QLabel(controlsFrame);
    m_currentPathLabel->setStyleSheet("color: #94a3b8; font-size: 11px; font-family: 'Consolas', monospace;");
    m_progressBar = new QProgressBar(controlsFrame);
    m_progressBar->setRange(0, 0);
    m_progressBar->setVisible(false);

    controlsLayout->addWidget(m_statsLabel);
    controlsLayout->addWidget(m_currentPathLabel);
    controlsLayout->addWidget(m_progressBar);
    scanLayout->addWidget(controlsFrame);

    m_table = new QTableWidget(scanTab);
    m_table->setColumnCount(5);
    m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->verticalHeader()->setVisible(false);
    scanLayout->addWidget(m_table, 1);

    auto *actionRow = new QHBoxLayout();
    actionRow->setSpacing(8);

    m_btnQuarantineFile = new QPushButton(scanTab);
    m_btnQuarantineFile->setObjectName("btnQuarantine");
    m_btnQuarantineFile->setCursor(Qt::PointingHandCursor);
    m_btnQuarantineFile->setEnabled(false);

    m_btnDeleteFile = new QPushButton(scanTab);
    m_btnDeleteFile->setObjectName("btnDanger");
    m_btnDeleteFile->setCursor(Qt::PointingHandCursor);
    m_btnDeleteFile->setEnabled(false);

    m_btnVerifyVt = new QPushButton(scanTab);
    m_btnVerifyVt->setObjectName("btnScanner");
    m_btnVerifyVt->setCursor(Qt::PointingHandCursor);
    m_btnVerifyVt->setEnabled(false);

    m_btnRegisterVuln = new QPushButton(scanTab);
    m_btnRegisterVuln->setObjectName("btnPrimary");
    m_btnRegisterVuln->setCursor(Qt::PointingHandCursor);
    m_btnRegisterVuln->setEnabled(false);

    m_btnOpenLocation = new QPushButton(scanTab);
    m_btnOpenLocation->setObjectName("btnSecondary");
    m_btnOpenLocation->setCursor(Qt::PointingHandCursor);
    m_btnOpenLocation->setEnabled(false);

    actionRow->addWidget(m_btnQuarantineFile);
    actionRow->addWidget(m_btnDeleteFile);
    actionRow->addWidget(m_btnVerifyVt);
    actionRow->addWidget(m_btnRegisterVuln);
    actionRow->addWidget(m_btnOpenLocation);
    actionRow->addStretch(1);
    scanLayout->addLayout(actionRow);

    m_tabs->addTab(scanTab, "Device Scan");

    // --- Tab 2: Quarantine Vault ---
    auto *qTab = new QWidget(this);
    auto *qLayout = new QVBoxLayout(qTab);
    qLayout->setContentsMargins(12, 12, 12, 12);
    qLayout->setSpacing(10);

    m_quarantineHintLabel = new QLabel(qTab);
    m_quarantineHintLabel->setStyleSheet("color: #fde68a; background-color: #291c09; border: 1px solid #92400e; border-radius: 6px; padding: 8px 12px; font-size: 12px;");
    m_quarantineHintLabel->setWordWrap(true);
    qLayout->addWidget(m_quarantineHintLabel);

    m_quarantineTable = new QTableWidget(qTab);
    m_quarantineTable->setColumnCount(5);
    m_quarantineTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_quarantineTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_quarantineTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_quarantineTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_quarantineTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    m_quarantineTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_quarantineTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_quarantineTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_quarantineTable->verticalHeader()->setVisible(false);
    qLayout->addWidget(m_quarantineTable, 1);

    auto *qBtnRow = new QHBoxLayout();
    qBtnRow->setSpacing(8);

    m_btnRestoreQuarantine = new QPushButton(qTab);
    m_btnRestoreQuarantine->setObjectName("btnScanner");
    m_btnRestoreQuarantine->setCursor(Qt::PointingHandCursor);
    m_btnRestoreQuarantine->setEnabled(false);

    m_btnDeleteQuarantine = new QPushButton(qTab);
    m_btnDeleteQuarantine->setObjectName("btnDanger");
    m_btnDeleteQuarantine->setCursor(Qt::PointingHandCursor);
    m_btnDeleteQuarantine->setEnabled(false);

    m_btnRefreshQuarantine = new QPushButton(qTab);
    m_btnRefreshQuarantine->setObjectName("btnSecondary");
    m_btnRefreshQuarantine->setCursor(Qt::PointingHandCursor);

    qBtnRow->addWidget(m_btnRestoreQuarantine);
    qBtnRow->addWidget(m_btnDeleteQuarantine);
    qBtnRow->addStretch(1);
    qBtnRow->addWidget(m_btnRefreshQuarantine);
    qLayout->addLayout(qBtnRow);

    m_tabs->addTab(qTab, "Quarantine Vault");
    mainLayout->addWidget(m_tabs, 1);

    // Close Footer
    auto *closeRow = new QHBoxLayout();
    closeRow->addStretch(1);
    m_btnClose = new QPushButton(this);
    m_btnClose->setObjectName("btnSecondary");
    m_btnClose->setCursor(Qt::PointingHandCursor);
    closeRow->addWidget(m_btnClose);
    mainLayout->addLayout(closeRow);

    // Connections
    connect(m_btnQuickScan, &QPushButton::clicked, this, &DeviceScannerDialog::onQuickScanClicked);
    connect(m_btnFolderScan, &QPushButton::clicked, this, &DeviceScannerDialog::onFolderScanClicked);
    connect(m_btnHomeScan, &QPushButton::clicked, this, &DeviceScannerDialog::onHomeScanClicked);
    connect(m_btnStopScan, &QPushButton::clicked, this, &DeviceScannerDialog::onStopScanClicked);
    connect(m_table, &QTableWidget::itemSelectionChanged, this, &DeviceScannerDialog::onSelectionChanged);
    connect(m_btnQuarantineFile, &QPushButton::clicked, this, &DeviceScannerDialog::onQuarantineSelectedClicked);
    connect(m_btnDeleteFile, &QPushButton::clicked, this, &DeviceScannerDialog::onDeleteSelectedClicked);
    connect(m_btnVerifyVt, &QPushButton::clicked, this, &DeviceScannerDialog::onVerifyVirusTotalClicked);
    connect(m_btnRegisterVuln, &QPushButton::clicked, this, &DeviceScannerDialog::onRegisterVulnClicked);
    connect(m_btnOpenLocation, &QPushButton::clicked, this, &DeviceScannerDialog::onOpenLocationClicked);

    connect(m_quarantineTable, &QTableWidget::itemSelectionChanged, this, &DeviceScannerDialog::onQuarantineSelectionChanged);
    connect(m_btnRestoreQuarantine, &QPushButton::clicked, this, &DeviceScannerDialog::onRestoreQuarantinedClicked);
    connect(m_btnDeleteQuarantine, &QPushButton::clicked, this, &DeviceScannerDialog::onDeleteQuarantinedClicked);
    connect(m_btnRefreshQuarantine, &QPushButton::clicked, this, &DeviceScannerDialog::refreshQuarantineTable);
    connect(m_btnClose, &QPushButton::clicked, this, &QDialog::accept);
}

void DeviceScannerDialog::setLanguage(bool isArabic) {
    m_isArabic = isArabic;
    setLayoutDirection(isArabic ? Qt::RightToLeft : Qt::LeftToRight);

    setWindowTitle(trText(
        "CyberGuard Defender - Local Device Threat Scanner & Quarantine",
        "CyberGuard Defender - فاحص ملفات الجهاز والحجر الصحي"));

    m_titleLabel->setText(trText(
        "🛡️ Device File Threat Scanner & Quarantine Vault",
        "🛡️ فاحص ملفات الجهاز والحجر الصحي (Defender)"));

    m_subtitleLabel->setText(trText(
        "Scan local folders for malware signatures (EICAR), disguised executables, double extensions, and malicious scripts.",
        "فحص مجلدات الجهاز لاكتشاف التهديدات، الملفات التنفيذية المموهة، الامتدادات المزدوجة، والسكربتات الضارة."));

    m_safetyBanner->setText(trText(
        "🔒 Safe Mode Active: CyberGuard will NEVER delete or quarantine any file automatically. All threats require your explicit review.",
        "🔒 وضع الأمان مفعّل: لن يقوم البرنامج بحذف أو عزل أي ملف تلقائياً أبداً. يتم إعلامك بكل ملف خطر وتأكيد قرارك أولاً."));

    m_tabs->setTabText(0, trText("🛡️ Device Scan", "🛡️ فحص الجهاز"));
    m_tabs->setTabText(1, trText("🔒 Quarantine Vault", "🔒 الحجر الصحي"));

    m_btnQuickScan->setText(trText("⚡ Quick Scan (High-Risk Areas)", "⚡ فحص سريع (المناطق الحساسة)"));
    m_btnFolderScan->setText(trText("📂 Scan Specific Folder...", "📂 فحص مجلد محدد..."));
    m_btnHomeScan->setText(trText("💻 Scan User Profile", "💻 فحص ملفات المستخدم"));
    m_btnStopScan->setText(trText("⏹ Stop", "⏹ إيقاف"));

    if (!m_isScanning) {
        m_statsLabel->setText(trText("Ready to scan your device.", "جاهز لبدء فحص ملفات الجهاز."));
        m_currentPathLabel->setText("");
    }

    m_table->setHorizontalHeaderLabels(isArabic
        ? QStringList{"اسم الملف", "الخطورة", "نوع الاكتشاف", "سبب التحذير", "المسار الكامل"}
        : QStringList{"File Name", "Risk", "Detection", "Reason", "Full Path"});

    m_btnQuarantineFile->setText(trText("🔒 Move to Quarantine", "🔒 نقل للحجر الصحي"));
    m_btnDeleteFile->setText(trText("🗑️ Delete Permanently...", "🗑️ حذف نهائي..."));
    m_btnVerifyVt->setText(trText("🔍 Verify on VirusTotal", "🔍 فحص عبر VirusTotal"));
    m_btnRegisterVuln->setText(trText("🛡️ Log as Vulnerability", "🛡️ تسجيل كثغرة أمنية"));
    m_btnOpenLocation->setText(trText("📁 Open Location", "📁 فتح المجلد"));

    m_quarantineHintLabel->setText(trText(
        "Quarantined files are isolated with a disabled '.quarantine' extension so they cannot run. You can restore safe files or permanently delete threats.",
        "الملفات المعزولة في الحجر الصحي يتم تعطيل امتدادها (.quarantine) لمنع تشغيلها. يمكنك استرجاع الملف إذا كان سليماً أو حذفه نهائياً."));

    m_quarantineTable->setHorizontalHeaderLabels(isArabic
        ? QStringList{"اسم الملف", "نوع الاكتشاف", "تاريخ العزل", "بصمة SHA-256", "المسار الأصلي"}
        : QStringList{"File Name", "Detection", "Quarantined At", "SHA-256", "Original Path"});

    m_btnRestoreQuarantine->setText(trText("♻️ Restore File", "♻️ استرجاع الملف"));
    m_btnDeleteQuarantine->setText(trText("🗑️ Delete Permanently", "🗑️ حذف نهائي"));
    m_btnRefreshQuarantine->setText(trText("🔄 Refresh", "🔄 تحديث"));
    m_btnClose->setText(trText("Close", "إغلاق"));
}

void DeviceScannerDialog::onQuickScanClicked() {
    QStringList dirs;
    dirs << QStandardPaths::writableLocation(QStandardPaths::DownloadLocation)
         << QStandardPaths::writableLocation(QStandardPaths::DesktopLocation)
         << QDir::tempPath();

    const QString startupDir = QStandardPaths::writableLocation(QStandardPaths::ApplicationsLocation) + "/Startup";
    if (QDir(startupDir).exists()) {
        dirs << startupDir;
    }

    startScanDirs(dirs, trText("Quick Scan", "الفحص السريع"));
}

void DeviceScannerDialog::onFolderScanClicked() {
    QString dir = QFileDialog::getExistingDirectory(
        this,
        trText("Select Folder or Drive to Scan", "اختر المجلد أو القرص المراد فحصه"),
        QDir::homePath()
    );
    if (dir.isEmpty()) return;

    startScanDirs({dir}, trText("Folder Scan", "فحص المجلد"));
}

void DeviceScannerDialog::onHomeScanClicked() {
    startScanDirs({QDir::homePath()}, trText("User Profile Scan", "فحص ملفات المستخدم"));
}

void DeviceScannerDialog::onStopScanClicked() {
    if (m_worker) {
        m_worker->requestCancel();
        m_btnStopScan->setEnabled(false);
        m_statsLabel->setText(trText("Stopping scan...", "جاري إيقاف الفحص..."));
    }
}

void DeviceScannerDialog::stopActiveScan() {
    if (m_worker) {
        m_worker->requestCancel();
    }
    if (m_scanThread) {
        m_scanThread->quit();
        m_scanThread->wait(3000);
        m_scanThread = nullptr;
        m_worker = nullptr;
    }
    m_isScanning = false;
}

void DeviceScannerDialog::startScanDirs(const QStringList &dirs, const QString &modeTitle) {
    stopActiveScan();

    m_findings.clear();
    m_table->setRowCount(0);
    updateActionButtons();

    m_isScanning = true;
    m_btnQuickScan->setEnabled(false);
    m_btnFolderScan->setEnabled(false);
    m_btnHomeScan->setEnabled(false);
    m_btnStopScan->setEnabled(true);
    m_progressBar->setVisible(true);
    m_statsLabel->setText(trText(
        QString("Running %1...").arg(modeTitle),
        QString("جاري تشغيل %1...").arg(modeTitle)));

    m_scanThread = new QThread(this);
    m_worker = new DeviceScanWorker(dirs, m_isArabic);
    m_worker->moveToThread(m_scanThread);

    connect(m_scanThread, &QThread::started, m_worker, &DeviceScanWorker::startScan);
    connect(m_worker, &DeviceScanWorker::progressUpdated, this, &DeviceScannerDialog::onWorkerProgress);
    connect(m_worker, &DeviceScanWorker::threatDetected, this, &DeviceScannerDialog::onWorkerThreatDetected);
    connect(m_worker, &DeviceScanWorker::scanFinished, this, &DeviceScannerDialog::onWorkerFinished);
    connect(m_worker, &DeviceScanWorker::scanFinished, m_scanThread, &QThread::quit);
    connect(m_scanThread, &QThread::finished, m_worker, &QObject::deleteLater);
    connect(m_scanThread, &QThread::finished, m_scanThread, &QObject::deleteLater);

    m_scanThread->start();
}

void DeviceScannerDialog::onWorkerProgress(int filesScanned, int threatsFound, const QString &currentPath) {
    m_statsLabel->setText(trText(
        QString("Scanning... Files Inspected: %1   |   Threats Detected: %2").arg(filesScanned).arg(threatsFound),
        QString("جاري الفحص... الملفات المفحوصة: %1   |   التهديدات المكتشفة: %2").arg(filesScanned).arg(threatsFound)));

    QString displayPath = currentPath;
    if (displayPath.length() > 95) {
        displayPath = "..." + displayPath.right(92);
    }
    m_currentPathLabel->setText(displayPath);
}

void DeviceScannerDialog::onWorkerThreatDetected(const DeviceThreatFinding &finding) {
    m_findings.push_back(finding);

    const int row = m_table->rowCount();
    m_table->insertRow(row);

    auto *nameItem = new QTableWidgetItem(finding.fileName);
    const bool isMal = (finding.riskLevel == ThreatLevel::Malicious);
    auto *riskItem = new QTableWidgetItem(isMal
        ? trText("CRITICAL / MALICIOUS", "خطير / خبيث")
        : trText("SUSPICIOUS", "مشبوه"));
    auto *detItem = new QTableWidgetItem(finding.detectionName);
    auto *reasonItem = new QTableWidgetItem(finding.reason);
    auto *pathItem = new QTableWidgetItem(finding.filePath);

    QColor bg = isMal ? QColor(65, 16, 20) : QColor(65, 42, 12);
    QColor fg = isMal ? QColor(248, 113, 113) : QColor(251, 191, 36);
    for (auto *item : {nameItem, riskItem, detItem, reasonItem, pathItem}) {
        item->setBackground(bg);
    }
    riskItem->setForeground(fg);
    QFont f = riskItem->font();
    f.setBold(true);
    riskItem->setFont(f);

    m_table->setItem(row, 0, nameItem);
    m_table->setItem(row, 1, riskItem);
    m_table->setItem(row, 2, detItem);
    m_table->setItem(row, 3, reasonItem);
    m_table->setItem(row, 4, pathItem);
}

void DeviceScannerDialog::onWorkerFinished(int totalFiles, int totalThreats, bool wasCancelled) {
    m_isScanning = false;
    m_scanThread = nullptr;
    m_worker = nullptr;

    m_btnQuickScan->setEnabled(true);
    m_btnFolderScan->setEnabled(true);
    m_btnHomeScan->setEnabled(true);
    m_btnStopScan->setEnabled(false);
    m_progressBar->setVisible(false);
    m_currentPathLabel->setText("");

    if (wasCancelled) {
        m_statsLabel->setText(trText(
            QString("Scan stopped by user. Files Inspected: %1   |   Threats Found: %2").arg(totalFiles).arg(totalThreats),
            QString("تم إيقاف الفحص. الملفات المفحوصة: %1   |   التهديدات المكتشفة: %2").arg(totalFiles).arg(totalThreats)));
    } else if (totalThreats == 0) {
        m_statsLabel->setText(trText(
            QString("✅ Scan Complete: %1 files inspected — No threats found!").arg(totalFiles),
            QString("✅ اكتمل الفحص: تم فحص %1 ملف — الجهاز نظيف ولم يتم رصد تهديدات!").arg(totalFiles)));
    } else {
        m_statsLabel->setText(trText(
            QString("⚠️ Scan Complete: %1 files inspected — %2 threat(s) detected! Review below before taking action.")
                .arg(totalFiles).arg(totalThreats),
            QString("⚠️ اكتمل الفحص: تم فحص %1 ملف — تم اكتشاف %2 تهديد! راجع النتائج أدناه قبل العزل أو الحذف.")
                .arg(totalFiles).arg(totalThreats)));
    }
}

void DeviceScannerDialog::onSelectionChanged() {
    updateActionButtons();
}

void DeviceScannerDialog::updateActionButtons() {
    int row = m_table->currentRow();
    bool hasSel = (row >= 0 && row < static_cast<int>(m_findings.size()));
    m_btnQuarantineFile->setEnabled(hasSel);
    m_btnDeleteFile->setEnabled(hasSel);
    m_btnVerifyVt->setEnabled(hasSel);
    m_btnRegisterVuln->setEnabled(hasSel);
    m_btnOpenLocation->setEnabled(hasSel);
}

bool DeviceScannerDialog::moveFileSafely(const QString &srcPath, const QString &dstPath) {
    if (QFile::rename(srcPath, dstPath)) {
        return true;
    }
    // Cross-volume fallback (copy then remove)
    if (QFile::copy(srcPath, dstPath)) {
        if (QFile::remove(srcPath)) {
            return true;
        }
        QFile::remove(dstPath);
    }
    return false;
}

void DeviceScannerDialog::onQuarantineSelectedClicked() {
    int row = m_table->currentRow();
    if (row < 0 || row >= static_cast<int>(m_findings.size())) return;

    const DeviceThreatFinding f = m_findings[static_cast<size_t>(row)];

    QString confirmMsg = trText(
        QString("Move this flagged file to CyberGuard Quarantine Vault?\n\n"
                "File: %1\nDetection: %2\n\nIt will be disabled (.quarantine) and can be restored or deleted later.")
            .arg(f.filePath, f.detectionName),
        QString("نقل هذا الملف إلى الحجر الصحي (Quarantine Vault)؟\n\n"
                "الملف: %1\nالاكتشاف: %2\n\nسيتم تعطيل امتداده (.quarantine) ويمكنك استرجاعه أو حذفه لاحقاً.")
            .arg(f.filePath, f.detectionName));

    auto reply = QMessageBox::question(this,
        trText("🔒 Confirm Quarantine", "🔒 تأكيد النقل للحجر الصحي"),
        confirmMsg,
        QMessageBox::Yes | QMessageBox::No, QMessageBox::Yes);
    if (reply != QMessageBox::Yes) return;

    const QString vaultDir = QCoreApplication::applicationDirPath() + "/quarantine";
    QDir().mkpath(vaultDir);
    const QString stamp = QDateTime::currentDateTime().toString("yyyyMMdd_HHmmss_zzz");
    const QString qPath = QString("%1/%2_%3.quarantine").arg(vaultDir, stamp, f.fileName);

    if (moveFileSafely(f.filePath, qPath)) {
        QuarantineEntry qe;
        qe.fileName = f.fileName.toStdString();
        qe.originalPath = f.filePath.toStdString();
        qe.quarantinePath = qPath.toStdString();
        qe.sha256 = f.sha256Hash.toStdString();
        qe.detectionName = f.detectionName.toStdString();
        qe.reason = f.reason.toStdString();
        qe.quarantinedAt = QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss").toStdString();
        DatabaseManager::instance().saveQuarantineEntry(qe);

        AuditEntry audit;
        audit.action = "QUARANTINE_FILE";
        audit.performedBy = "Defender Scanner";
        audit.details = QString("Quarantined %1 -> %2 (%3)").arg(f.filePath, qPath, f.detectionName).toStdString();
        audit.reason = "User-confirmed threat isolation";
        DatabaseManager::instance().logAudit(audit);

        m_findings.erase(m_findings.begin() + row);
        m_table->removeRow(row);
        updateActionButtons();
        refreshQuarantineTable();

        QMessageBox::information(this,
            trText("File Quarantined", "تم عزل الملف"),
            trText("The file has been safely isolated in the Quarantine Vault.",
                   "تم عزل الملف بأمان داخل الحجر الصحي."));
    } else {
        QMessageBox::critical(this,
            trText("Quarantine Failed", "فشل العزل"),
            trText("Could not move the file to Quarantine. Check if it is currently open or requires Administrator rights.",
                   "تعذر نقل الملف للحجر الصحي. قد يكون قيد الاستخدام أو يتطلب صلاحيات المسؤول."));
    }
}

void DeviceScannerDialog::onDeleteSelectedClicked() {
    int row = m_table->currentRow();
    if (row < 0 || row >= static_cast<int>(m_findings.size())) return;

    const DeviceThreatFinding f = m_findings[static_cast<size_t>(row)];

    QString confirmMsg = trText(
        QString("Are you sure you want to permanently delete this flagged file?\n\n"
                "File: %1\nDetection: %2\nReason: %3\nSHA-256: %4\n\n"
                "This action cannot be undone.")
            .arg(f.filePath, f.detectionName, f.reason, f.sha256Hash),
        QString("هل أنت متأكد من حذف هذا الملف نهائياً من الجهاز؟\n\n"
                "الملف: %1\nالاكتشاف: %2\nالسبب: %3\nبصمة SHA-256: %4\n\n"
                "لا يمكن التراجع عن الحذف بعد التنفيذ.")
            .arg(f.filePath, f.detectionName, f.reason, f.sha256Hash));

    auto reply = QMessageBox::warning(this,
        trText("⚠️ Confirm File Deletion", "⚠️ تأكيد حذف الملف"),
        confirmMsg,
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);

    if (reply != QMessageBox::Yes) return;

    if (QFile::remove(f.filePath)) {
        AuditEntry audit;
        audit.action = "DELETE_THREAT_FILE";
        audit.performedBy = "Defender Scanner";
        audit.details = QString("Deleted flagged file %1 (%2) [SHA256: %3]")
            .arg(f.filePath, f.detectionName, f.sha256Hash).toStdString();
        audit.reason = "User-confirmed threat removal";
        DatabaseManager::instance().logAudit(audit);

        m_findings.erase(m_findings.begin() + row);
        m_table->removeRow(row);
        updateActionButtons();

        QMessageBox::information(this,
            trText("File Removed", "تم حذف الملف"),
            trText("The flagged file has been deleted and logged in the Audit Trail.",
                   "تم حذف الملف الخطر وتسجيل العملية في سجل التدقيق الأمني."));
    } else {
        QMessageBox::critical(this,
            trText("Deletion Failed", "فشل الحذف"),
            trText("Could not delete the file. It may be in use by another process or require Administrator privileges.",
                   "تعذر حذف الملف. قد يكون قيد الاستخدام من برنامج آخر أو يتطلب صلاحيات المسؤول."));
    }
}

void DeviceScannerDialog::onVerifyVirusTotalClicked() {
    int row = m_table->currentRow();
    if (row < 0 || row >= static_cast<int>(m_findings.size())) return;

    const QString path = m_findings[static_cast<size_t>(row)].filePath;
    auto *dlg = new UrlScannerDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setLanguage(m_isArabic);
    connect(dlg, &UrlScannerDialog::threatRegisteredAsVulnerability, this, &DeviceScannerDialog::threatRegisteredAsVulnerability);
    dlg->show();
    dlg->scanLocalFile(path);
}

void DeviceScannerDialog::onRegisterVulnClicked() {
    int row = m_table->currentRow();
    if (row < 0 || row >= static_cast<int>(m_findings.size())) return;

    const DeviceThreatFinding &f = m_findings[static_cast<size_t>(row)];

    Vulnerability v;
    v.id = VulnerabilityEngine::instance().generateUniqueVulnId("VULN-HOST-", 4001);
    v.title = trText(
        QString("Host Threat: %1 (%2)").arg(f.fileName, f.detectionName),
        QString("تهديد على الجهاز: %1 (%2)").arg(f.fileName, f.detectionName)).toStdString();
    v.description = trText(
        QString("Detected by Device Defender Scanner.\nPath: %1\nReason: %2\nSHA-256: %3")
            .arg(f.filePath, f.reason, f.sha256Hash),
        QString("تم رصده بواسطة فاحص الجهاز Defender.\nالمسار: %1\nالسبب: %2\nSHA-256: %3")
            .arg(f.filePath, f.reason, f.sha256Hash)).toStdString();

    if (f.riskLevel == ThreatLevel::Malicious) {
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
    v.proof = QString("SHA256=%1 | %2").arg(f.sha256Hash, f.filePath).toStdString();
    v.discoveredDate = QDate::currentDate().toString("yyyy-MM-dd").toStdString();
    v.targetRemediationDate = QDate::currentDate().addDays(v.slaDaysRemaining).toString("yyyy-MM-dd").toStdString();

    VulnerabilityEngine::instance().registerVulnerability(v);
    emit threatRegisteredAsVulnerability();

    QMessageBox::information(this,
        trText("Threat Logged", "تم تسجيل التهديد"),
        trText(
            QString("Threat logged as %1 in CyberGuard's Binary Max-Heap & SQLite database!"),
            QString("تم تسجيل التهديد برقم %1 في الـ Binary Max-Heap وقاعدة البيانات!"))
        .arg(QString::fromStdString(v.id)));
}

void DeviceScannerDialog::onOpenLocationClicked() {
    int row = m_table->currentRow();
    if (row < 0 || row >= static_cast<int>(m_findings.size())) return;

    const QString nativePath = QDir::toNativeSeparators(m_findings[static_cast<size_t>(row)].filePath);
    QProcess::startDetached("explorer.exe", {"/select,", nativePath});
}

void DeviceScannerDialog::refreshQuarantineTable() {
    m_quarantineEntries = DatabaseManager::instance().getAllQuarantineEntries();
    m_quarantineTable->setRowCount(0);

    for (const auto &e : m_quarantineEntries) {
        const int row = m_quarantineTable->rowCount();
        m_quarantineTable->insertRow(row);
        m_quarantineTable->setItem(row, 0, new QTableWidgetItem(QString::fromStdString(e.fileName)));
        m_quarantineTable->setItem(row, 1, new QTableWidgetItem(QString::fromStdString(e.detectionName)));
        m_quarantineTable->setItem(row, 2, new QTableWidgetItem(QString::fromStdString(e.quarantinedAt)));
        m_quarantineTable->setItem(row, 3, new QTableWidgetItem(QString::fromStdString(e.sha256)));
        m_quarantineTable->setItem(row, 4, new QTableWidgetItem(QString::fromStdString(e.originalPath)));
    }
    updateQuarantineButtons();
}

void DeviceScannerDialog::onQuarantineSelectionChanged() {
    updateQuarantineButtons();
}

void DeviceScannerDialog::updateQuarantineButtons() {
    int row = m_quarantineTable->currentRow();
    bool hasSel = (row >= 0 && row < static_cast<int>(m_quarantineEntries.size()));
    m_btnRestoreQuarantine->setEnabled(hasSel);
    m_btnDeleteQuarantine->setEnabled(hasSel);
}

void DeviceScannerDialog::onRestoreQuarantinedClicked() {
    int row = m_quarantineTable->currentRow();
    if (row < 0 || row >= static_cast<int>(m_quarantineEntries.size())) return;

    const QuarantineEntry entry = m_quarantineEntries[static_cast<size_t>(row)];
    const QString qPath = QString::fromStdString(entry.quarantinePath);
    const QString origPath = QString::fromStdString(entry.originalPath);

    auto reply = QMessageBox::question(this,
        trText("♻️ Confirm Restore", "♻️ تأكيد الاسترجاع"),
        trText(
            QString("Restore '%1' back to its original path?\n%2").arg(QString::fromStdString(entry.fileName), origPath),
            QString("هل تريد استرجاع الملف '%1' إلى مساره الأصلي؟\n%2").arg(QString::fromStdString(entry.fileName), origPath)),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (reply != QMessageBox::Yes) return;

    QFileInfo origInfo(origPath);
    QDir().mkpath(origInfo.absolutePath());

    if (!QFile::exists(qPath) || moveFileSafely(qPath, origPath)) {
        DatabaseManager::instance().deleteQuarantineEntry(entry.id);

        AuditEntry audit;
        audit.action = "RESTORE_QUARANTINE";
        audit.performedBy = "Defender Scanner";
        audit.details = QString("Restored quarantined file %1 -> %2").arg(qPath, origPath).toStdString();
        audit.reason = "User restored file from Quarantine Vault";
        DatabaseManager::instance().logAudit(audit);

        refreshQuarantineTable();
        QMessageBox::information(this,
            trText("File Restored", "تم الاسترجاع"),
            trText("The file has been restored to its original location.",
                   "تم استرجاع الملف إلى مكانه الأصلي بنجاح."));
    } else {
        QMessageBox::critical(this,
            trText("Restore Failed", "فشل الاسترجاع"),
            trText("Could not restore the file (target may already exist or lack permissions).",
                   "تعذر استرجاع الملف (قد يكون هناك ملف بنفس الاسم أو نقص في الصلاحيات)."));
    }
}

void DeviceScannerDialog::onDeleteQuarantinedClicked() {
    int row = m_quarantineTable->currentRow();
    if (row < 0 || row >= static_cast<int>(m_quarantineEntries.size())) return;

    const QuarantineEntry entry = m_quarantineEntries[static_cast<size_t>(row)];
    const QString qPath = QString::fromStdString(entry.quarantinePath);

    auto reply = QMessageBox::warning(this,
        trText("⚠️ Permanent Delete", "⚠️ حذف نهائي"),
        trText(
            QString("Permanently delete '%1' from Quarantine Vault? This cannot be undone.").arg(QString::fromStdString(entry.fileName)),
            QString("هل أنت متأكد من الحذف النهائي للملف '%1' من الحجر الصحي؟ لا يمكن التراجع.").arg(QString::fromStdString(entry.fileName))),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (reply != QMessageBox::Yes) return;

    if (QFile::exists(qPath)) {
        QFile::remove(qPath);
    }
    DatabaseManager::instance().deleteQuarantineEntry(entry.id);

    AuditEntry audit;
    audit.action = "DELETE_QUARANTINED_FILE";
    audit.performedBy = "Defender Scanner";
    audit.details = QString("Permanently deleted quarantined file %1").arg(QString::fromStdString(entry.originalPath)).toStdString();
    audit.reason = "User confirmed permanent deletion from Quarantine Vault";
    DatabaseManager::instance().logAudit(audit);

    refreshQuarantineTable();
}

void DeviceScannerDialog::applyTheme() {
    setStyleSheet(
        "QDialog { background-color: #0d131f; color: #e0e6ed; font-family: 'Segoe UI', Arial, sans-serif; }"
        "#dlgTitle { font-size: 20px; font-weight: bold; color: #00e5ff; }"
        "#dlgSub { font-size: 12px; color: #8899ac; }"
        "#safetyBanner { background-color: #0f2922; color: #6ee7b7; border: 1px solid #059669; border-radius: 6px; padding: 8px 12px; font-size: 12px; font-weight: bold; }"
        "#cardFrame { background-color: #131c2b; border: 1px solid #1f2d42; border-radius: 8px; padding: 12px; }"
        "QTabWidget#defenderTabs::pane { background-color: #101725; border: 1px solid #1f2d42; border-radius: 8px; top: -1px; }"
        "QTabBar::tab { background-color: #0f1622; color: #94a3b8; border: 1px solid #1f2d42; border-bottom: none; border-top-left-radius: 6px; border-top-right-radius: 6px; padding: 8px 18px; font-weight: bold; font-size: 12px; margin-right: 4px; }"
        "QTabBar::tab:selected { background-color: #131c2b; color: #00e5ff; border-color: #00b4d8; }"
        "QPushButton#btnPrimary { background-color: #00b4d8; color: #0b1320; font-weight: bold; border: none; border-radius: 6px; padding: 8px 14px; font-size: 12px; }"
        "QPushButton#btnPrimary:hover { background-color: #00e5ff; }"
        "QPushButton#btnPrimary:disabled { background-color: #1e3a4c; color: #64748b; }"
        "QPushButton#btnQuarantine { background-color: #78350f; color: #fde68a; border: 1px solid #d97706; border-radius: 6px; padding: 8px 14px; font-weight: bold; font-size: 12px; }"
        "QPushButton#btnQuarantine:hover { background-color: #d97706; color: #ffffff; }"
        "QPushButton#btnQuarantine:disabled { background-color: #291e12; color: #6e5c47; border-color: #4a351c; }"
        "QPushButton#btnScanner { background-color: #064e3b; color: #34d399; border: 1px solid #10b981; border-radius: 6px; padding: 8px 14px; font-weight: bold; font-size: 12px; }"
        "QPushButton#btnScanner:hover { background-color: #10b981; color: #064e3b; }"
        "QPushButton#btnScanner:disabled { background-color: #172723; color: #4b635b; border-color: #1f3b33; }"
        "QPushButton#btnSecondary { background-color: #1b2638; color: #ccd6e0; border: 1px solid #2b3a50; border-radius: 6px; padding: 8px 14px; font-weight: bold; font-size: 12px; }"
        "QPushButton#btnSecondary:hover { background-color: #24334a; }"
        "QPushButton#btnSecondary:disabled { background-color: #151c28; color: #475569; }"
        "QPushButton#btnDanger { background-color: #7f1d1d; color: #fca5a5; border: 1px solid #dc2626; border-radius: 6px; padding: 8px 14px; font-weight: bold; font-size: 12px; }"
        "QPushButton#btnDanger:hover { background-color: #dc2626; color: #ffffff; }"
        "QPushButton#btnDanger:disabled { background-color: #2a181b; color: #6b4b4f; border-color: #452328; }"
        "QProgressBar { background-color: #121a27; border: 1px solid #1f2d42; border-radius: 4px; height: 8px; }"
        "QProgressBar::chunk { background-color: #00e5ff; border-radius: 3px; }"
        "QTableWidget { background-color: #121a27; border: 1px solid #1f2b3e; border-radius: 6px; gridline-color: #1b2535; font-size: 12px; selection-background-color: #1c3354; }"
        "QHeaderView::section { background-color: #0f1622; color: #7f93aa; font-weight: bold; padding: 8px; border: none; border-bottom: 2px solid #1f2b3e; }"
    );
}

} // namespace CyberGuard

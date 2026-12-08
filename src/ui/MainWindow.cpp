#include "MainWindow.h"
#include "LanguageManager.h"
#include "UrlScannerDialog.h"
#include "AuditLogDialog.h"
#include "AttackPathDialog.h"
#include "VulnerabilityDialog.h"
#include "DeviceScannerDialog.h"
#include "CveLookupDialog.h"
#include "../domain/VulnerabilityEngine.h"
#include <QApplication>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QMessageBox>
#include <QInputDialog>
#include <QFileDialog>
#include <QDesktopServices>
#include <QUrl>
#include <QDateTime>
#include <QFrame>
#include <QDialog>
#include <QTextBrowser>
#include <QResizeEvent>
#include <QKeyEvent>
#include <QEvent>
#include <QPainter>
#include <QPixmap>
#include <QIcon>
#include <QEasingCurve>
#include <QStyle>
#include <QMenu>

namespace CyberGuard {

namespace {

QIcon createThreeDotsIcon(const QColor &color) {
    QPixmap pix(32, 32);
    pix.fill(Qt::transparent);
    QPainter p(&pix);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.setPen(Qt::NoPen);
    p.setBrush(color);
    const qreal cx = 16.0;
    const qreal r = 2.3;
    p.drawEllipse(QPointF(cx, 8.5), r, r);
    p.drawEllipse(QPointF(cx, 16.0), r, r);
    p.drawEllipse(QPointF(cx, 23.5), r, r);
    return QIcon(pix);
}

} // namespace

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent) {
    setWindowTitle("CyberGuard - Vulnerability Management & Prioritization Platform");
    resize(1200, 750);

    setupUi();
    applyCyberTheme();
    refreshTable();
}

void MainWindow::setupUi() {
    auto *central = new QWidget(this);
    setCentralWidget(central);

    auto *mainLayout = new QVBoxLayout(central);
    mainLayout->setContentsMargins(24, 20, 24, 20);
    mainLayout->setSpacing(16);

    // Top Header
    auto *headerLayout = new QHBoxLayout();
    headerLayout->setSpacing(12);
    auto *titleVBox = new QVBoxLayout();
    titleVBox->setSpacing(4);
    m_titleLabel = new QLabel("🛡️ CyberGuard Engine", this);
    m_titleLabel->setObjectName("titleLabel");
    m_subtitleLabel = new QLabel("Academic Priority Engine powered by Custom Binary Max-Heap & Custom Hash Table (C++17 + Qt6 + SQLite)", this);
    m_subtitleLabel->setObjectName("subtitleLabel");
    titleVBox->addWidget(m_titleLabel);
    titleVBox->addWidget(m_subtitleLabel);
    headerLayout->addLayout(titleVBox, 1);

    m_uniHeaderBadge = new QFrame(this);
    m_uniHeaderBadge->setObjectName("uniHeaderBadge");
    m_uniHeaderBadge->setToolTip("Innovation University");
    auto *uniBadgeLayout = new QHBoxLayout(m_uniHeaderBadge);
    uniBadgeLayout->setContentsMargins(10, 5, 10, 5);
    uniBadgeLayout->setSpacing(0);
    auto *uniLogoLabel = new QLabel(m_uniHeaderBadge);
    uniLogoLabel->setStyleSheet("background: transparent; border: none;");
    QPixmap uniPix(":/assets/innovation_university_logo.png");
    if (!uniPix.isNull()) {
        uniLogoLabel->setPixmap(uniPix.scaledToHeight(28, Qt::SmoothTransformation));
    } else {
        uniLogoLabel->setText("Innovation University");
        uniLogoLabel->setStyleSheet("color: #5d4593; font-weight: bold; font-size: 13px; background: transparent;");
    }
    uniBadgeLayout->addWidget(uniLogoLabel);
    headerLayout->addWidget(m_uniHeaderBadge, 0, Qt::AlignVCenter);

    m_btnMenu = new QPushButton(this);
    m_btnMenu->setObjectName("btnMenu");
    m_btnMenu->setFixedSize(42, 42);
    m_btnMenu->setIcon(createThreeDotsIcon(QColor("#00e5ff")));
    m_btnMenu->setIconSize(QSize(22, 22));
    m_btnMenu->setCursor(Qt::PointingHandCursor);
    m_btnMenu->setToolTip("Menu & Tools");
    headerLayout->addWidget(m_btnMenu, 0, Qt::AlignVCenter);
    mainLayout->addLayout(headerLayout);

    // Live Data Structures Status Bar (Academic Panel)
    auto *dsPanel = new QFrame(this);
    dsPanel->setObjectName("academicPanel");
    auto *dsLayout = new QHBoxLayout(dsPanel);
    dsLayout->setContentsMargins(14, 8, 14, 8);

    m_heapRootLabel = new QLabel("Max-Heap Top: Evaluating...", this);
    m_heapRootLabel->setObjectName("academicLabel");
    m_hashTableMetricsLabel = new QLabel("Hash Table: Load Factor 0.0 | Collisions: 0", this);
    m_hashTableMetricsLabel->setObjectName("academicLabel");

    dsLayout->addWidget(m_heapRootLabel, 2);
    dsLayout->addWidget(m_hashTableMetricsLabel, 2);
    mainLayout->addWidget(dsPanel);

    // KPI Cards
    auto *cardsLayout = new QHBoxLayout();
    cardsLayout->setSpacing(14);

    auto createCard = [central](const QString &title, QLabel *&titleLabelOut, QLabel *&valueLabel, const QString &color) {
        auto *frame = new QFrame(central);
        frame->setObjectName("kpiCard");
        auto *v = new QVBoxLayout(frame);
        v->setContentsMargins(14, 10, 14, 10);
        titleLabelOut = new QLabel(title, frame);
        titleLabelOut->setObjectName("kpiTitle");
        valueLabel = new QLabel("0", frame);
        valueLabel->setObjectName("kpiValue");
        valueLabel->setStyleSheet(QString("color: %1;").arg(color));
        v->addWidget(titleLabelOut);
        v->addWidget(valueLabel);
        return frame;
    };

    cardsLayout->addWidget(createCard("Total Tracked", m_lblTotalTitle, m_totalCountLabel, "#00e5ff"));
    cardsLayout->addWidget(createCard("Critical Severities", m_lblCriticalTitle, m_criticalCountLabel, "#ff1744"));
    cardsLayout->addWidget(createCard("In Remediation", m_lblInProgressTitle, m_inProgressCountLabel, "#ff9100"));
    cardsLayout->addWidget(createCard("Resolved / Closed", m_lblFixedTitle, m_fixedCountLabel, "#00e676"));
    mainLayout->addLayout(cardsLayout);

    // Severity Distribution Breakdown Bar
    auto *sevBarFrame = new QFrame(this);
    sevBarFrame->setObjectName("sevBarFrame");
    auto *sevBarRow = new QHBoxLayout(sevBarFrame);
    sevBarRow->setContentsMargins(12, 6, 12, 6);
    sevBarRow->setSpacing(12);

    auto *barTrack = new QWidget(sevBarFrame);
    barTrack->setFixedHeight(10);
    auto *trackLayout = new QHBoxLayout(barTrack);
    trackLayout->setContentsMargins(0, 0, 0, 0);
    trackLayout->setSpacing(2);

    m_sevBarCrit = new QWidget(barTrack);
    m_sevBarCrit->setStyleSheet("background-color: #ff1744; border-radius: 3px;");
    m_sevBarHigh = new QWidget(barTrack);
    m_sevBarHigh->setStyleSheet("background-color: #ff9100; border-radius: 3px;");
    m_sevBarMed = new QWidget(barTrack);
    m_sevBarMed->setStyleSheet("background-color: #38bdf8; border-radius: 3px;");
    m_sevBarLow = new QWidget(barTrack);
    m_sevBarLow->setStyleSheet("background-color: #00e676; border-radius: 3px;");

    trackLayout->addWidget(m_sevBarCrit, 1);
    trackLayout->addWidget(m_sevBarHigh, 1);
    trackLayout->addWidget(m_sevBarMed, 1);
    trackLayout->addWidget(m_sevBarLow, 1);

    m_sevDistLegend = new QLabel(sevBarFrame);
    m_sevDistLegend->setStyleSheet("font-size: 11px; color: #94a3b8; font-weight: 600;");

    sevBarRow->addWidget(barTrack, 2);
    sevBarRow->addWidget(m_sevDistLegend, 3);
    mainLayout->addWidget(sevBarFrame);

    // Filter & Search Toolbar
    auto *toolbarLayout = new QHBoxLayout();
    toolbarLayout->setSpacing(8);

    m_searchEdit = new QLineEdit(this);
    m_searchEdit->setPlaceholderText("Search by VULN-ID, Title, or Owner...");
    toolbarLayout->addWidget(m_searchEdit, 3);

    m_severityFilter = new QComboBox(this);
    m_severityFilter->addItems({"All Severities", "Critical", "High", "Medium", "Low"});
    toolbarLayout->addWidget(m_severityFilter, 1);

    m_btnImportCsv = new QPushButton("Import CSV", this);
    m_btnImportCsv->setObjectName("btnCsv");
    toolbarLayout->addWidget(m_btnImportCsv);

    m_btnExportCsv = new QPushButton("Export CSV", this);
    m_btnExportCsv->setObjectName("btnCsv");
    toolbarLayout->addWidget(m_btnExportCsv);

    m_btnPdf = new QPushButton("Executive PDF", this);
    m_btnPdf->setObjectName("btnPdf");
    toolbarLayout->addWidget(m_btnPdf);

    m_btnNew = new QPushButton("+ Register", this);
    m_btnNew->setObjectName("btnPrimary");
    toolbarLayout->addWidget(m_btnNew);

    m_btnRefresh = new QPushButton("Refresh", this);
    m_btnRefresh->setObjectName("btnSecondary");
    toolbarLayout->addWidget(m_btnRefresh);

    mainLayout->addLayout(toolbarLayout);

    // Table
    m_table = new QTableWidget(this);
    m_table->setColumnCount(7);
    m_table->setHorizontalHeaderLabels({
        "Vuln ID", "Title", "Severity", "Priority Score", "SLA Status", "Status", "Owner"
    });
    m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(6, QHeaderView::ResizeToContents);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->verticalHeader()->setVisible(false);
    m_table->setContextMenuPolicy(Qt::CustomContextMenu);

    mainLayout->addWidget(m_table);

    setupSideDrawer(central);

    // Signal Connections
    connect(m_btnMenu, &QPushButton::clicked, this, &MainWindow::toggleSideDrawer);
    connect(m_searchEdit, &QLineEdit::textChanged, this, &MainWindow::onSearchChanged);
    connect(m_severityFilter, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &MainWindow::onFilterSeverityChanged);
    connect(m_btnNew, &QPushButton::clicked, this, &MainWindow::onAddNewVulnerabilityClicked);
    connect(m_btnRefresh, &QPushButton::clicked, this, &MainWindow::refreshTable);
    connect(m_btnVerify, &QPushButton::clicked, this, &MainWindow::onRunAcademicVerification);
    connect(m_btnUrlScanner, &QPushButton::clicked, this, &MainWindow::onOpenUrlScannerClicked);
    connect(m_btnFileScanner, &QPushButton::clicked, this, &MainWindow::onOpenFileScannerClicked);
    connect(m_btnDeviceScanner, &QPushButton::clicked, this, &MainWindow::onOpenDeviceScannerClicked);
    connect(m_btnCveLookup, &QPushButton::clicked, this, &MainWindow::onOpenCveLookupClicked);
    connect(m_btnAttackPath, &QPushButton::clicked, this, &MainWindow::onOpenAttackPathClicked);
    connect(m_btnAuditLog, &QPushButton::clicked, this, &MainWindow::onOpenAuditLogClicked);
    connect(m_btnAbout, &QPushButton::clicked, this, &MainWindow::onOpenAboutClicked);
    connect(m_btnImportCsv, &QPushButton::clicked, this, &MainWindow::onImportCsvClicked);
    connect(m_btnExportCsv, &QPushButton::clicked, this, &MainWindow::onExportCsvClicked);
    connect(m_btnPdf, &QPushButton::clicked, this, &MainWindow::onGeneratePdfReportClicked);
    connect(m_btnLangSwitch, &QPushButton::clicked, this, &MainWindow::onToggleLanguageClicked);
    connect(m_table, &QTableWidget::cellDoubleClicked, this, &MainWindow::onRowSelected);
    connect(m_table, &QTableWidget::customContextMenuRequested, this, &MainWindow::onTableContextMenu);
}

void MainWindow::setupSideDrawer(QWidget *central) {
    m_drawerBackdrop = new QWidget(central);
    m_drawerBackdrop->setObjectName("drawerBackdrop");
    m_drawerBackdrop->installEventFilter(this);
    m_drawerBackdrop->hide();

    m_sideDrawer = new QFrame(central);
    m_sideDrawer->setObjectName("sideDrawer");
    m_sideDrawer->setFixedWidth(DRAWER_WIDTH);
    m_sideDrawer->hide();

    auto *drawerLayout = new QVBoxLayout(m_sideDrawer);
    drawerLayout->setContentsMargins(18, 20, 18, 20);
    drawerLayout->setSpacing(10);

    // Drawer Header
    auto *drawerHeader = new QHBoxLayout();
    drawerHeader->setSpacing(8);
    m_drawerTitleLabel = new QLabel("Tools & Menu", m_sideDrawer);
    m_drawerTitleLabel->setObjectName("drawerTitle");
    m_btnCloseDrawer = new QPushButton("✕", m_sideDrawer);
    m_btnCloseDrawer->setObjectName("btnCloseDrawer");
    m_btnCloseDrawer->setFixedSize(32, 32);
    m_btnCloseDrawer->setCursor(Qt::PointingHandCursor);
    m_btnCloseDrawer->setToolTip("Close Menu");
    drawerHeader->addWidget(m_drawerTitleLabel, 1);
    drawerHeader->addWidget(m_btnCloseDrawer, 0);
    drawerLayout->addLayout(drawerHeader);

    auto *topDivider = new QFrame(m_sideDrawer);
    topDivider->setObjectName("drawerDivider");
    topDivider->setFrameShape(QFrame::HLine);
    drawerLayout->addWidget(topDivider);

    auto makeNavButton = [this](const QString &text, const QString &objectName) {
        auto *btn = new QPushButton(text, m_sideDrawer);
        btn->setObjectName(objectName);
        btn->setMinimumHeight(42);
        btn->setCursor(Qt::PointingHandCursor);
        return btn;
    };

    // Security Tools Section
    m_drawerToolsSectionLabel = new QLabel("SECURITY TOOLS", m_sideDrawer);
    m_drawerToolsSectionLabel->setObjectName("drawerSectionLabel");
    drawerLayout->addWidget(m_drawerToolsSectionLabel);

    m_btnUrlScanner = makeNavButton("🔍  URL Threat Scanner", "btnScanner");
    m_btnFileScanner = makeNavButton("📁  File Scanner (VirusTotal)", "btnFileScanner");
    m_btnDeviceScanner = makeNavButton("🛡️  Device Scan (Defender)", "btnDeviceScanner");
    m_btnCveLookup = makeNavButton("🔎  Live CVE Lookup (NVD)", "btnCveLookup");
    m_btnAttackPath = makeNavButton("🗺️  Attack Path Simulator", "btnPathNav");
    m_btnAuditLog = makeNavButton("📋  Audit Trail", "btnAudit");
    drawerLayout->addWidget(m_btnUrlScanner);
    drawerLayout->addWidget(m_btnFileScanner);
    drawerLayout->addWidget(m_btnDeviceScanner);
    drawerLayout->addWidget(m_btnCveLookup);
    drawerLayout->addWidget(m_btnAttackPath);
    drawerLayout->addWidget(m_btnAuditLog);

    // System & Diagnostics Section
    m_drawerSystemSectionLabel = new QLabel("SYSTEM & DIAGNOSTICS", m_sideDrawer);
    m_drawerSystemSectionLabel->setObjectName("drawerSectionLabel");
    drawerLayout->addWidget(m_drawerSystemSectionLabel);

    m_btnVerify = makeNavButton("⚙️  Verify Data Structures", "btnAcademic");
    m_btnAbout = makeNavButton("ℹ️  About", "btnAbout");
    drawerLayout->addWidget(m_btnVerify);
    drawerLayout->addWidget(m_btnAbout);

    drawerLayout->addStretch(1);

    auto *bottomDivider = new QFrame(m_sideDrawer);
    bottomDivider->setObjectName("drawerDivider");
    bottomDivider->setFrameShape(QFrame::HLine);
    drawerLayout->addWidget(bottomDivider);

    // Preferences Section
    m_drawerPrefsSectionLabel = new QLabel("PREFERENCES", m_sideDrawer);
    m_drawerPrefsSectionLabel->setObjectName("drawerSectionLabel");
    drawerLayout->addWidget(m_drawerPrefsSectionLabel);

    m_btnLangSwitch = makeNavButton("🌐  عربي", "btnLang");
    drawerLayout->addWidget(m_btnLangSwitch);

    // University Branding Footer Card inside Side Drawer
    auto *drawerUniCard = new QFrame(m_sideDrawer);
    drawerUniCard->setObjectName("drawerUniCard");
    auto *drawerUniLayout = new QVBoxLayout(drawerUniCard);
    drawerUniLayout->setContentsMargins(10, 10, 10, 10);
    drawerUniLayout->setSpacing(6);

    auto *drawerUniPill = new QFrame(drawerUniCard);
    drawerUniPill->setObjectName("uniHeaderBadge");
    auto *pillLayout = new QHBoxLayout(drawerUniPill);
    pillLayout->setContentsMargins(10, 6, 10, 6);
    auto *drawerLogo = new QLabel(drawerUniPill);
    drawerLogo->setAlignment(Qt::AlignCenter);
    drawerLogo->setStyleSheet("background: transparent; border: none;");
    QPixmap drawerUniPix(":/assets/innovation_university_logo.png");
    if (!drawerUniPix.isNull()) {
        drawerLogo->setPixmap(drawerUniPix.scaledToHeight(30, Qt::SmoothTransformation));
    } else {
        drawerLogo->setText("Innovation University");
    }
    pillLayout->addWidget(drawerLogo, 0, Qt::AlignCenter);

    m_drawerUniLabel = new QLabel("Innovation University", drawerUniCard);
    m_drawerUniLabel->setObjectName("drawerUniCaption");
    m_drawerUniLabel->setAlignment(Qt::AlignCenter);

    drawerUniLayout->addWidget(drawerUniPill, 0, Qt::AlignCenter);
    drawerUniLayout->addWidget(m_drawerUniLabel);
    drawerLayout->addWidget(drawerUniCard);

    m_drawerAnim = new QPropertyAnimation(m_sideDrawer, "geometry", this);
    m_drawerAnim->setDuration(220);
    m_drawerAnim->setEasingCurve(QEasingCurve::OutCubic);

    connect(m_btnCloseDrawer, &QPushButton::clicked, this, &MainWindow::closeSideDrawer);
    connect(m_drawerAnim, &QPropertyAnimation::finished, this, [this]() {
        if (!m_drawerOpen) {
            if (m_sideDrawer) m_sideDrawer->hide();
            if (m_drawerBackdrop) m_drawerBackdrop->hide();
        }
    });
}

void MainWindow::toggleSideDrawer() {
    if (m_drawerOpen) {
        closeSideDrawer();
    } else {
        openSideDrawer();
    }
}

void MainWindow::openSideDrawer() {
    if (!centralWidget() || !m_sideDrawer || !m_drawerBackdrop) return;
    m_drawerOpen = true;

    m_drawerBackdrop->setGeometry(centralWidget()->rect());
    m_drawerBackdrop->show();
    m_drawerBackdrop->raise();

    const int w = centralWidget()->width();
    const int h = centralWidget()->height();
    const bool isAr = LanguageManager::instance().isArabic();
    const QRect closedRect = isAr ? QRect(-DRAWER_WIDTH, 0, DRAWER_WIDTH, h)
                                  : QRect(w, 0, DRAWER_WIDTH, h);

    if (m_sideDrawer->isHidden()) {
        m_sideDrawer->setGeometry(closedRect);
    }
    m_sideDrawer->show();
    m_sideDrawer->raise();

    updateSideDrawerGeometry(true);
}

void MainWindow::closeSideDrawer() {
    if (!m_drawerOpen) return;
    m_drawerOpen = false;
    updateSideDrawerGeometry(true);
}

void MainWindow::updateSideDrawerGeometry(bool animate) {
    if (!centralWidget() || !m_sideDrawer || !m_drawerBackdrop) return;

    const int w = centralWidget()->width();
    const int h = centralWidget()->height();
    const bool isAr = LanguageManager::instance().isArabic();

    m_drawerBackdrop->setGeometry(centralWidget()->rect());

    const QRect openRect = isAr ? QRect(0, 0, DRAWER_WIDTH, h)
                                : QRect(w - DRAWER_WIDTH, 0, DRAWER_WIDTH, h);
    const QRect closedRect = isAr ? QRect(-DRAWER_WIDTH, 0, DRAWER_WIDTH, h)
                                  : QRect(w, 0, DRAWER_WIDTH, h);
    const QRect targetRect = m_drawerOpen ? openRect : closedRect;

    if (animate && m_drawerAnim) {
        m_drawerAnim->stop();
        m_drawerAnim->setStartValue(m_sideDrawer->geometry());
        m_drawerAnim->setEndValue(targetRect);
        m_drawerAnim->start();
    } else {
        if (m_drawerAnim) m_drawerAnim->stop();
        m_sideDrawer->setGeometry(targetRect);
    }
}

void MainWindow::resizeEvent(QResizeEvent *event) {
    QMainWindow::resizeEvent(event);
    if (m_drawerOpen) {
        updateSideDrawerGeometry(false);
    }
}

void MainWindow::keyPressEvent(QKeyEvent *event) {
    if (event->key() == Qt::Key_Escape && m_drawerOpen) {
        closeSideDrawer();
        event->accept();
        return;
    }
    QMainWindow::keyPressEvent(event);
}

bool MainWindow::eventFilter(QObject *watched, QEvent *event) {
    if (watched == m_drawerBackdrop && event->type() == QEvent::MouseButtonPress) {
        closeSideDrawer();
        return true;
    }
    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::refreshTable() {
    // 3-Tier Rule: Presentation calls Domain Engine, which interacts with Heap, Hash Table & SQLite
    m_cachedVulns = VulnerabilityEngine::instance().getPrioritizedVulnerabilities();
    updateKpiStats();
    onSearchChanged(m_searchEdit->text());

    // Update Academic Panel
    const bool isAr = LanguageManager::instance().isArabic();
    Vulnerability topVuln;
    const auto& heapStats = VulnerabilityEngine::instance().getHeapStats();
    if (VulnerabilityEngine::instance().getHighestPriorityVulnerability(topVuln)) {
        if (isAr) {
            m_heapRootLabel->setText(QString::fromUtf8("\u200Fأعلى أولوية (Max-Heap): \u200E%1\u200F — %2 | الدرجة: %3 | الحجم: %4 | المقارنات: %5 | التبديل: %6")
                .arg(QString::fromStdString(topVuln.id),
                     QString::fromStdString(topVuln.title),
                     QString::number(topVuln.riskScore, 'f', 1),
                     QString::number(m_cachedVulns.size()),
                     QString::number(heapStats.totalComparisons),
                     QString::number(heapStats.totalSwaps)));
        } else {
            m_heapRootLabel->setText(QString("Max-Heap Root: %1 — %2 | Score: %3 | Size: %4 | Comps: %5 | Swaps: %6")
                .arg(QString::fromStdString(topVuln.id),
                     QString::fromStdString(topVuln.title),
                     QString::number(topVuln.riskScore, 'f', 1),
                     QString::number(m_cachedVulns.size()),
                     QString::number(heapStats.totalComparisons),
                     QString::number(heapStats.totalSwaps)));
        }
    } else {
        m_heapRootLabel->setText(isAr ? "Max-Heap: فارغ" : "Max-Heap: Empty");
    }

    double loadFactor = VulnerabilityEngine::instance().getHashTableLoadFactor();
    size_t collisions = VulnerabilityEngine::instance().getHashTableCollisions();
    size_t rehashes = VulnerabilityEngine::instance().getHashTableRehashCount();
    if (isAr) {
        m_hashTableMetricsLabel->setText(QString::fromUtf8("\u200Fجدول التجزئة: معامل التحميل %1 | التصادمات: %2 | إعادة التحجيم: %3 | العناصر: %4")
            .arg(QString::number(loadFactor, 'f', 2), QString::number(collisions), QString::number(rehashes), QString::number(m_cachedVulns.size())));
    } else {
        m_hashTableMetricsLabel->setText(QString("Hash Table: Load Factor %1 | Collisions: %2 | Rehashes: %3 | Elements: %4")
            .arg(QString::number(loadFactor, 'f', 2), QString::number(collisions), QString::number(rehashes), QString::number(m_cachedVulns.size())));
    }
}

void MainWindow::updateKpiStats() {
    int total = static_cast<int>(m_cachedVulns.size());
    int critical = 0;
    int high = 0;
    int medium = 0;
    int low = 0;
    int inProgress = 0;
    int fixed = 0;

    for (const auto &v : m_cachedVulns) {
        switch (v.severity) {
            case Severity::Critical: critical++; break;
            case Severity::High: high++; break;
            case Severity::Medium: medium++; break;
            case Severity::Low: low++; break;
        }
        if (v.status == Status::InProgress) inProgress++;
        if (v.status == Status::Fixed || v.status == Status::Verified || v.status == Status::Closed) fixed++;
    }

    if (m_totalCountLabel) m_totalCountLabel->setText(QString::number(total));
    if (m_criticalCountLabel) m_criticalCountLabel->setText(QString::number(critical));
    if (m_inProgressCountLabel) m_inProgressCountLabel->setText(QString::number(inProgress));
    if (m_fixedCountLabel) m_fixedCountLabel->setText(QString::number(fixed));

    if (m_sevBarCrit && m_sevBarCrit->parentWidget()) {
        auto *trackLayout = qobject_cast<QHBoxLayout*>(m_sevBarCrit->parentWidget()->layout());
        if (trackLayout) {
            auto setSeg = [trackLayout](QWidget *w, int idx, int count) {
                w->setVisible(count > 0);
                trackLayout->setStretch(idx, std::max(0, count));
            };
            setSeg(m_sevBarCrit, 0, critical);
            setSeg(m_sevBarHigh, 1, high);
            setSeg(m_sevBarMed, 2, medium);
            setSeg(m_sevBarLow, 3, low);
        }
    }

    if (m_sevDistLegend) {
        const bool isAr = LanguageManager::instance().isArabic();
        if (isAr) {
            m_sevDistLegend->setText(QString("توزيع الخطورة:   🔴 حرجة: %1   🟠 عالية: %2   🔵 متوسطة: %3   🟢 منخفضة: %4")
                .arg(critical).arg(high).arg(medium).arg(low));
        } else {
            m_sevDistLegend->setText(QString("Severity Breakdown:   🔴 Critical: %1   🟠 High: %2   🔵 Medium: %3   🟢 Low: %4")
                .arg(critical).arg(high).arg(medium).arg(low));
        }
    }
}

void MainWindow::onSearchChanged(const QString &text) {
    m_table->setRowCount(0);
    int filterIndex = m_severityFilter->currentIndex();

    const bool isAr = LanguageManager::instance().isArabic();
    for (const auto &v : m_cachedVulns) {
        bool matchesSearch = text.isEmpty() ||
            QString::fromStdString(v.id).contains(text, Qt::CaseInsensitive) ||
            QString::fromStdString(v.title).contains(text, Qt::CaseInsensitive) ||
            QString::fromStdString(v.owner).contains(text, Qt::CaseInsensitive);

        bool matchesSeverity = true;
        if (filterIndex == 1 && v.severity != Severity::Critical) matchesSeverity = false;
        else if (filterIndex == 2 && v.severity != Severity::High) matchesSeverity = false;
        else if (filterIndex == 3 && v.severity != Severity::Medium) matchesSeverity = false;
        else if (filterIndex == 4 && v.severity != Severity::Low) matchesSeverity = false;

        if (matchesSearch && matchesSeverity) {
            int row = m_table->rowCount();
            m_table->insertRow(row);

            auto *idItem = new QTableWidgetItem(QString::fromStdString(v.id));
            auto *titleItem = new QTableWidgetItem(QString::fromStdString(v.title));

            QString sevText;
            if (isAr) {
                switch(v.severity) {
                    case Severity::Critical: sevText = "حرجة"; break;
                    case Severity::High: sevText = "عالية"; break;
                    case Severity::Medium: sevText = "متوسطة"; break;
                    case Severity::Low: sevText = "منخفضة"; break;
                }
            } else {
                switch(v.severity) {
                    case Severity::Critical: sevText = "Critical"; break;
                    case Severity::High: sevText = "High"; break;
                    case Severity::Medium: sevText = "Medium"; break;
                    case Severity::Low: sevText = "Low"; break;
                }
            }
            auto *sevItem = new QTableWidgetItem(sevText);

            auto *scoreItem = new QTableWidgetItem(QString::number(v.riskScore, 'f', 1));
            scoreItem->setTextAlignment(Qt::AlignCenter);

            QString slaText;
            if (isAr) {
                if (v.slaDaysRemaining <= 2) {
                    slaText = QString("فوري (%1 يوم)").arg(v.slaDaysRemaining);
                } else {
                    slaText = QString("%1 يوم متبقي").arg(v.slaDaysRemaining);
                }
            } else {
                if (v.slaDaysRemaining <= 2) {
                    slaText = QString("%1d (Immediate)").arg(v.slaDaysRemaining);
                } else {
                    slaText = QString("%1 days remaining").arg(v.slaDaysRemaining);
                }
            }
            auto *slaItem = new QTableWidgetItem(slaText);

            QString statusText;
            if (isAr) {
                switch(v.status) {
                    case Status::New: statusText = "جديدة"; break;
                    case Status::InProgress: statusText = "قيد المعالجة"; break;
                    case Status::Fixed: statusText = "تم الإصلاح"; break;
                    case Status::Verified: statusText = "تم التحقق"; break;
                    case Status::Closed: statusText = "مغلقة"; break;
                }
            } else {
                switch(v.status) {
                    case Status::New: statusText = "New"; break;
                    case Status::InProgress: statusText = "In Progress"; break;
                    case Status::Fixed: statusText = "Fixed"; break;
                    case Status::Verified: statusText = "Verified"; break;
                    case Status::Closed: statusText = "Closed"; break;
                }
            }
            auto *statusItem = new QTableWidgetItem(statusText);
            auto *ownerItem = new QTableWidgetItem(QString::fromStdString(v.owner));

            // SLA Danger Highlighting (Visual UX Upgrade)
            if (v.slaDaysRemaining <= 2 && v.status != Status::Fixed && v.status != Status::Closed && v.status != Status::Verified) {
                QColor dangerBg(60, 15, 15);
                QColor dangerFg(255, 120, 120);
                idItem->setBackground(dangerBg);
                titleItem->setBackground(dangerBg);
                sevItem->setBackground(dangerBg);
                scoreItem->setBackground(dangerBg);
                slaItem->setBackground(dangerBg);
                statusItem->setBackground(dangerBg);
                ownerItem->setBackground(dangerBg);

                slaItem->setForeground(dangerFg);
                QFont f = slaItem->font();
                f.setBold(true);
                slaItem->setFont(f);
            }

            m_table->setItem(row, 0, idItem);
            m_table->setItem(row, 1, titleItem);
            m_table->setItem(row, 2, sevItem);
            m_table->setItem(row, 3, scoreItem);
            m_table->setItem(row, 4, slaItem);
            m_table->setItem(row, 5, statusItem);
            m_table->setItem(row, 6, ownerItem);
        }
    }
}

void MainWindow::onFilterSeverityChanged(int) {
    onSearchChanged(m_searchEdit->text());
}

QString MainWindow::trText(const QString &en, const QString &ar) const {
    return LanguageManager::instance().text(en, ar);
}

void MainWindow::onAddNewVulnerabilityClicked() {
    VulnerabilityDialog dlg(this);
    if (dlg.exec() == QDialog::Accepted) {
        refreshTable();
    }
}

void MainWindow::onRowSelected(int row, int) {
    if (row < 0 || row >= m_table->rowCount()) return;
    QString id = m_table->item(row, 0)->text();
    Vulnerability *vuln = VulnerabilityEngine::instance().findVulnerabilityById(id.toStdString());
    if (!vuln) return;

    VulnerabilityDialog dlg(*vuln, this);
    if (dlg.exec() == QDialog::Accepted) {
        refreshTable();
    }
}

void MainWindow::onTableContextMenu(const QPoint &pos) {
    QModelIndex idx = m_table->indexAt(pos);
    if (!idx.isValid()) return;

    int row = idx.row();
    m_table->selectRow(row);
    QString id = m_table->item(row, 0)->text();
    Vulnerability *vuln = VulnerabilityEngine::instance().findVulnerabilityById(id.toStdString());
    if (!vuln) return;

    const bool isAr = LanguageManager::instance().isArabic();
    QMenu menu(this);
    menu.setLayoutDirection(isAr ? Qt::RightToLeft : Qt::LeftToRight);

    QAction *actInspect = menu.addAction(trText("📝  Inspect / Edit Details", "📝  عرض / تعديل التفاصيل"));

    QMenu *statusMenu = menu.addMenu(trText("🔄  Change Status", "🔄  تغيير الحالة"));
    const QList<QPair<Status, QString>> statuses = {
        {Status::New, trText("New", "جديدة")},
        {Status::InProgress, trText("In Progress", "قيد المعالجة")},
        {Status::Fixed, trText("Fixed", "تم الإصلاح")},
        {Status::Verified, trText("Verified", "تم التحقق")},
        {Status::Closed, trText("Closed", "مغلقة")}
    };
    for (const auto &st : statuses) {
        QAction *a = statusMenu->addAction(st.second);
        a->setCheckable(true);
        a->setChecked(vuln->status == st.first);
        Status targetSt = st.first;
        connect(a, &QAction::triggered, this, [this, id, targetSt]() {
            VulnerabilityEngine::instance().updateVulnerabilityStatus(id.toStdString(), targetSt);
            refreshTable();
        });
    }

    QMenu *sevMenu = menu.addMenu(trText("⚠️  Change Severity", "⚠️  تغيير الخطورة"));
    const QList<QPair<Severity, QString>> severities = {
        {Severity::Critical, trText("Critical", "حرجة")},
        {Severity::High, trText("High", "عالية")},
        {Severity::Medium, trText("Medium", "متوسطة")},
        {Severity::Low, trText("Low", "منخفضة")}
    };
    for (const auto &sv : severities) {
        QAction *a = sevMenu->addAction(sv.second);
        a->setCheckable(true);
        a->setChecked(vuln->severity == sv.first);
        Severity targetSev = sv.first;
        connect(a, &QAction::triggered, this, [this, id, targetSev]() {
            VulnerabilityEngine::instance().updateVulnerabilitySeverity(id.toStdString(), targetSev);
            refreshTable();
        });
    }

    QAction *actAttackPath = menu.addAction(trText("🗺️  Simulate Attack Path for Asset", "🗺️  محاكاة مسار الهجوم للأصل"));
    menu.addSeparator();
    QAction *actDelete = menu.addAction(trText("🗑️  Delete Vulnerability", "🗑️  حذف الثغرة"));

    QString assetId = QString::fromStdString(vuln->affectedAssetId);
    QAction *chosen = menu.exec(m_table->viewport()->mapToGlobal(pos));
    if (!chosen) return;

    if (chosen == actInspect) {
        onRowSelected(row, 0);
    } else if (chosen == actAttackPath) {
        auto *dlg = new AttackPathDialog(this);
        dlg->setAttribute(Qt::WA_DeleteOnClose);
        dlg->setLanguage(isAr);
        dlg->selectSourceAsset(assetId);
        dlg->exec();
    } else if (chosen == actDelete) {
        auto reply = QMessageBox::question(this,
            trText("Confirm Deletion", "تأكيد الحذف"),
            trText(QString("Delete vulnerability %1 permanently?"), QString("هل تريد حذف الثغرة %1 نهائياً؟")).arg(id),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (reply == QMessageBox::Yes) {
            VulnerabilityEngine::instance().deleteVulnerability(id.toStdString());
            refreshTable();
        }
    }
}

void MainWindow::onOpenUrlScannerClicked() {
    closeSideDrawer();
    auto *dlg = new UrlScannerDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setLanguage(LanguageManager::instance().isArabic());
    dlg->setActiveTab(UrlScannerDialog::ScanMode::Url);
    connect(dlg, &UrlScannerDialog::threatRegisteredAsVulnerability, this, &MainWindow::refreshTable);
    dlg->exec();
}

void MainWindow::onOpenFileScannerClicked() {
    closeSideDrawer();
    auto *dlg = new UrlScannerDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setLanguage(LanguageManager::instance().isArabic());
    dlg->setActiveTab(UrlScannerDialog::ScanMode::File);
    connect(dlg, &UrlScannerDialog::threatRegisteredAsVulnerability, this, &MainWindow::refreshTable);
    dlg->exec();
}

void MainWindow::onOpenDeviceScannerClicked() {
    closeSideDrawer();
    auto *dlg = new DeviceScannerDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setLanguage(LanguageManager::instance().isArabic());
    connect(dlg, &DeviceScannerDialog::threatRegisteredAsVulnerability, this, &MainWindow::refreshTable);
    dlg->exec();
}

void MainWindow::onOpenCveLookupClicked() {
    closeSideDrawer();
    auto *dlg = new CveLookupDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setLanguage(LanguageManager::instance().isArabic());
    connect(dlg, &CveLookupDialog::cveRegisteredAsVulnerability, this, &MainWindow::refreshTable);
    dlg->exec();
}

void MainWindow::onOpenAuditLogClicked() {
    closeSideDrawer();
    auto *dlg = new AuditLogDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setLanguage(LanguageManager::instance().isArabic());
    dlg->exec();
}

void MainWindow::onOpenAttackPathClicked() {
    closeSideDrawer();
    auto *dlg = new AttackPathDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setLanguage(LanguageManager::instance().isArabic());
    dlg->exec();
}

void MainWindow::onToggleLanguageClicked() {
    auto next = LanguageManager::instance().isArabic() ? AppLanguage::English : AppLanguage::Arabic;
    LanguageManager::instance().set(next);
    updateLanguage();
}

void MainWindow::updateLanguage() {
    const bool isAr = LanguageManager::instance().isArabic();
    setLayoutDirection(isAr ? Qt::RightToLeft : Qt::LeftToRight);

    setWindowTitle(isAr
        ? "CyberGuard - منصة إدارة وتحديد أولويات الثغرات الأمنية"
        : "CyberGuard - Vulnerability Management & Prioritization Platform");

    m_titleLabel->setText(isAr ? "🛡️ محرك CyberGuard" : "🛡️ CyberGuard Engine");
    m_subtitleLabel->setText(isAr
        ? "محرك تحديد الأولويات الأكاديمي المدعوم بـ Binary Max-Heap و Hash Table مخصص (C++17 + Qt6 + SQLite)"
        : "Academic Priority Engine powered by Custom Binary Max-Heap & Custom Hash Table (C++17 + Qt6 + SQLite)");

    m_btnMenu->setToolTip(isAr ? "القائمة والأدوات" : "Menu & Tools");
    if (m_uniHeaderBadge) m_uniHeaderBadge->setToolTip(isAr ? "جامعة الابتكار — Innovation University" : "Innovation University");
    if (m_drawerUniLabel) m_drawerUniLabel->setText(isAr ? "جامعة الابتكار — Innovation University" : "Innovation University");
    if (m_drawerTitleLabel) m_drawerTitleLabel->setText(isAr ? "القائمة والأدوات" : "Tools & Menu");
    if (m_btnCloseDrawer) m_btnCloseDrawer->setToolTip(isAr ? "إغلاق القائمة" : "Close Menu");
    if (m_drawerToolsSectionLabel) m_drawerToolsSectionLabel->setText(isAr ? "الأدوات الأمنية" : "SECURITY TOOLS");
    if (m_drawerSystemSectionLabel) m_drawerSystemSectionLabel->setText(isAr ? "النظام والفحص" : "SYSTEM & DIAGNOSTICS");
    if (m_drawerPrefsSectionLabel) m_drawerPrefsSectionLabel->setText(isAr ? "التفضيلات" : "PREFERENCES");

    m_btnUrlScanner->setText(isAr ? "🔍  فاحص روابط التهديدات" : "🔍  URL Threat Scanner");
    m_btnFileScanner->setText(isAr ? "📁  فاحص الملفات (VirusTotal)" : "📁  File Scanner (VirusTotal)");
    m_btnDeviceScanner->setText(isAr ? "🛡️  فاحص الجهاز (Defender)" : "🛡️  Device Scan (Defender)");
    m_btnCveLookup->setText(isAr ? "🔎  بحث الثغرات (NVD CVE)" : "🔎  Live CVE Lookup (NVD)");
    m_btnAttackPath->setText(isAr ? "🗺️  محاكي مسار الهجوم" : "🗺️  Attack Path Simulator");
    m_btnAuditLog->setText(isAr ? "📋  سجل التدقيق الأمني" : "📋  Audit Trail");
    m_btnVerify->setText(isAr ? "⚙️  فحص هياكل البيانات" : "⚙️  Verify Data Structures");
    m_btnAbout->setText(isAr ? "ℹ️  عن المشروع" : "ℹ️  About");
    m_btnLangSwitch->setText(isAr ? "🌐  English" : "🌐  عربي");

    if (m_lblTotalTitle) m_lblTotalTitle->setText(isAr ? "إجمالي الثغرات" : "Total Tracked");
    if (m_lblCriticalTitle) m_lblCriticalTitle->setText(isAr ? "الثغرات الحرجة" : "Critical Severities");
    if (m_lblInProgressTitle) m_lblInProgressTitle->setText(isAr ? "قيد المعالجة" : "In Remediation");
    if (m_lblFixedTitle) m_lblFixedTitle->setText(isAr ? "تم حلها / مغلقة" : "Resolved / Closed");

    m_searchEdit->setPlaceholderText(isAr
        ? "بحث بواسطة معرف الثغرة أو العنوان أو المالك..."
        : "Search by VULN-ID, Title, or Owner...");

    m_severityFilter->blockSignals(true);
    int currentIdx = m_severityFilter->currentIndex();
    m_severityFilter->clear();
    if (isAr) {
        m_severityFilter->addItems({"جميع المستويات", "حرجة", "عالية", "متوسطة", "منخفضة"});
    } else {
        m_severityFilter->addItems({"All Severities", "Critical", "High", "Medium", "Low"});
    }
    m_severityFilter->setCurrentIndex(currentIdx >= 0 ? currentIdx : 0);
    m_severityFilter->blockSignals(false);

    m_btnImportCsv->setText(isAr ? "استيراد CSV" : "Import CSV");
    m_btnExportCsv->setText(isAr ? "تصدير CSV" : "Export CSV");
    m_btnPdf->setText(isAr ? "تقرير PDF تنفيذي" : "Executive PDF");
    m_btnNew->setText(isAr ? "+ تسجيل ثغرة" : "+ Register");
    m_btnRefresh->setText(isAr ? "تحديث" : "Refresh");

    if (isAr) {
        m_table->setHorizontalHeaderLabels({
            "معرف الثغرة", "عنوان الثغرة", "الخطورة", "درجة الأولوية", "حالة الـ SLA", "الحالة", "المسؤول"
        });
    } else {
        m_table->setHorizontalHeaderLabels({
            "Vuln ID", "Title", "Severity", "Priority Score", "SLA Status", "Status", "Owner"
        });
    }

    applyCyberTheme();
    if (m_drawerOpen) {
        updateSideDrawerGeometry(false);
    }

    refreshTable();
}

void MainWindow::onExportCsvClicked() {
    QString fileName = QFileDialog::getSaveFileName(
        this,
        trText("Export Vulnerabilities to CSV", "تصدير الثغرات إلى ملف CSV"),
        "cyberguard_vulnerabilities.csv",
        trText("CSV Files (*.csv)", "ملفات CSV (*.csv)")
    );
    if (fileName.isEmpty()) return;

    if (VulnerabilityEngine::instance().exportToCsv(fileName.toStdString())) {
        QMessageBox::information(this,
            trText("Export Successful", "نجح التصدير"),
            trText(
                QString("Successfully exported all prioritized vulnerabilities to:\n%1"),
                QString("تم تصدير جميع الثغرات المرتبة بنجاح إلى:\n%1")).arg(fileName));
    } else {
        QMessageBox::critical(this,
            trText("Export Failed", "فشل التصدير"),
            trText("Could not write to the selected CSV file.", "تعذرت الكتابة إلى ملف CSV المحدد."));
    }
}

void MainWindow::onImportCsvClicked() {
    QString fileName = QFileDialog::getOpenFileName(
        this,
        trText("Import Vulnerabilities from CSV", "استيراد الثغرات من ملف CSV"),
        "",
        trText("CSV Files (*.csv);;All Files (*.*)", "ملفات CSV (*.csv);;كل الملفات (*.*)")
    );
    if (fileName.isEmpty()) return;

    int count = VulnerabilityEngine::instance().importFromCsv(fileName.toStdString());
    if (count > 0) {
        refreshTable();
        QMessageBox::information(this,
            trText("Import Complete", "اكتمل الاستيراد"),
            trText(
                QString("Successfully imported and prioritized %1 vulnerabilities into the Binary Max-Heap!"),
                QString("تم استيراد وترتيب %1 ثغرة بنجاح داخل Binary Max-Heap!")).arg(count));
    } else {
        QMessageBox::warning(this,
            trText("Import Result", "نتيجة الاستيراد"),
            trText("No valid records were imported from the selected file.", "لم يتم استيراد أي سجلات صالحة من الملف المحدد."));
    }
}

void MainWindow::onGeneratePdfReportClicked() {
    QString defaultName = QString("CyberGuard_Security_Report_%1.pdf")
        .arg(QDateTime::currentDateTime().toString("yyyyMMdd_HHmm"));
    QString fileName = QFileDialog::getSaveFileName(
        this,
        trText("Generate Executive PDF Security Report", "إنشاء التقرير الأمني التنفيذي PDF"),
        defaultName,
        trText("PDF Documents (*.pdf)", "مستندات PDF (*.pdf)")
    );
    if (fileName.isEmpty()) return;

    const bool isAr = LanguageManager::instance().isArabic();
    if (VulnerabilityEngine::instance().generatePdfReport(fileName.toStdString(), isAr)) {
        auto reply = QMessageBox::question(
            this,
            trText("PDF Report Generated", "تم إنشاء تقرير PDF"),
            trText(
                QString("Executive Security Report generated successfully at:\n%1\n\nWould you like to open it now?"),
                QString("تم إنشاء التقرير الأمني التنفيذي بنجاح في:\n%1\n\nهل تريد فتحه الآن؟")).arg(fileName),
            QMessageBox::Yes | QMessageBox::No
        );
        if (reply == QMessageBox::Yes) {
            QDesktopServices::openUrl(QUrl::fromLocalFile(fileName));
        }
    } else {
        QMessageBox::critical(this,
            trText("Generation Failed", "فشل الإنشاء"),
            trText("Could not generate the PDF report.", "تعذر إنشاء تقرير PDF."));
    }
}

void MainWindow::onRunAcademicVerification() {
    closeSideDrawer();
    bool heapValid = VulnerabilityEngine::instance().verifyDataStructuresIntegrity();
    double loadFactor = VulnerabilityEngine::instance().getHashTableLoadFactor();
    size_t collisions = VulnerabilityEngine::instance().getHashTableCollisions();
    size_t rehashes = VulnerabilityEngine::instance().getHashTableRehashCount();
    size_t count = VulnerabilityEngine::instance().getTotalVulnerabilities();
    const auto& heapStats = VulnerabilityEngine::instance().getHeapStats();
    const bool isAr = LanguageManager::instance().isArabic();

    std::string treeHtml = VulnerabilityEngine::instance().buildHeapTreeHtml(isAr);

    auto *dlg = new QDialog(this);
    dlg->setWindowTitle(trText("Academic Data Structures & Heap Visualizer", "فحص هياكل البيانات والمخطط الشجري للـ Heap"));
    dlg->resize(800, 600);
    dlg->setLayoutDirection(isAr ? Qt::RightToLeft : Qt::LeftToRight);

    auto *layout = new QVBoxLayout(dlg);

    auto *browser = new QTextBrowser(dlg);
    browser->setStyleSheet("background-color: #0d131f; color: #e0e6ed; border: 1px solid #1f2d42; border-radius: 8px; padding: 12px;");

    QString summaryHtml;
    if (isAr) {
        summaryHtml = QString(
            "<h2 style='color:#00e5ff;margin-top:0'>🛡️ تقرير فحص هياكل البيانات الأكاديمية</h2>"
            "<div style='background:#151f30;padding:12px;border-radius:6px;border:1px solid #24344d;margin-bottom:12px'>"
            "<h3 style='color:#38bdf8;margin:0 0 6px 0'>1. Binary Max-Heap المخصص (Indexed Heap)</h3>"
            "<ul>"
            "<li><b>الحالة:</b> <span style='color:%1'>%2</span></li>"
            "<li><b>الخاصية الأكاديمية:</b> شرط Max-Heap (الأب >= الأبناء) محقق بالكامل عبر جميع العقد.</li>"
            "<li><b>إجمالي العناصر:</b> %3 ثغرة</li>"
            "<li><b>إجمالي عمليات المقارنة:</b> %4</li>"
            "<li><b>إجمالي عمليات التبديل (Swaps):</b> %5</li>"
            "<li><b>آخر عملية:</b> %6 (مقارنات: %7, تبديل: %8)</li>"
            "<li><b>التعقيد النظري:</b> الإدراج والحذف: O(log n) | استرجاع الأعلى: O(1)</li>"
            "</ul>"
            "</div>"
            "<div style='background:#151f30;padding:12px;border-radius:6px;border:1px solid #24344d;margin-bottom:12px'>"
            "<h3 style='color:#38bdf8;margin:0 0 6px 0'>2. جدول التجزئة المخصص (Separate Chaining)</h3>"
            "<ul>"
            "<li><b>معامل التحميل الحالي (Load Factor):</b> %9 (الحد الأقصى للـ Rehash: 0.75)</li>"
            "<li><b>إجمالي التصادمات المعالجة:</b> %10</li>"
            "<li><b>عدد مرات إعادة التحجيم الديناميكي (Rehashes):</b> %11</li>"
            "<li><b>التعقيد النظري:</b> البحث/الإدراج/الحذف: O(1) في المتوسط</li>"
            "</ul>"
            "</div>"
            "<div style='background:#151f30;padding:12px;border-radius:6px;border:1px solid #24344d;margin-bottom:12px'>"
            "<h3 style='color:#38bdf8;margin:0 0 6px 0'>3. المزامنة ثنائية الاتجاه (Index Callback)</h3>"
            "<p style='margin:0'>يرتبط كل عنصر في جدول التجزئة مباشرة بفهرس موضعه الحالي داخل الـ Max-Heap عبر مؤشر <code>heapIndex</code>، مما يتيح تحديث أولوية أي ثغرة في زمن <b>O(log n)</b> دون الحاجة لمسح خطي O(n).</p>"
            "</div>"
            "<div style='background:#151f30;padding:12px;border-radius:6px;border:1px solid #24344d;margin-bottom:12px'>"
            "<h3 style='color:#38bdf8;margin:0 0 6px 0'>4. خوارزميات الترتيب والبحث المخصصة (Sorting &amp; Binary Search)</h3>"
            "<ul>"
            "<li><b>Merge Sort المخصص:</b> يُستخدم لترتيب الثغرات تنازلياً حسب درجة الخطورة في زمن مستقر <b>O(n log n)</b> دون الاعتماد على <code>std::sort</code>.</li>"
            "<li><b>Quick Sort المخصص (Median-of-Three):</b> يُستخدم لفرز المعرّفات تصاعدياً في متوسط زمن <b>O(n log n)</b>.</li>"
            "<li><b>Binary Search المخصص:</b> بحث ثنائي في زمن <b>O(log n)</b> عن معرف الثغرة أو عدّ الثغرات فوق حد خطورة معين.</li>"
            "</ul>"
            "</div>"
            "<div style='background:#151f30;padding:12px;border-radius:6px;border:1px solid #24344d;margin-bottom:12px'>"
            "<h3 style='color:#38bdf8;margin:0 0 6px 0'>5. القائمة المترابطة المزدوجة والطابور والرسم البياني (Linked List, Queue &amp; Graph)</h3>"
            "<p style='margin:0'>قائمة مترابطة مزدوجة <code>CustomLinkedList&lt;T&gt;</code> مبنية من الصفر مع طابور <code>CustomQueue&lt;T&gt;</code> يغذي خوارزمية BFS داخل <code>CustomDirectedGraph</code> إلى جانب Dijkstra و DFS.</p>"
            "</div>"
            "<h3 style='color:#00e5ff'>🌳 المخطط الشجري للـ Max-Heap (أول 4 مستويات هرمية):</h3>"
            "%12"
        ).arg(heapValid ? "#00e676" : "#ff1744",
              heapValid ? "متوافق 100% (Valid Invariant)" : "غير صالح (Invalid)",
              QString::number(count),
              QString::number(heapStats.totalComparisons),
              QString::number(heapStats.totalSwaps),
              QString::fromStdString(heapStats.lastOpName),
              QString::number(heapStats.lastOpComparisons),
              QString::number(heapStats.lastOpSwaps),
              QString::number(loadFactor, 'f', 2),
              QString::number(collisions),
              QString::number(rehashes),
              QString::fromStdString(treeHtml));
    } else {
        summaryHtml = QString(
            "<h2 style='color:#00e5ff;margin-top:0'>🛡️ Academic Data Structures Audit Report</h2>"
            "<div style='background:#151f30;padding:12px;border-radius:6px;border:1px solid #24344d;margin-bottom:12px'>"
            "<h3 style='color:#38bdf8;margin:0 0 6px 0'>1. Custom Binary Max-Heap (Indexed Heap)</h3>"
            "<ul>"
            "<li><b>Status:</b> <span style='color:%1'>%2</span></li>"
            "<li><b>Invariant:</b> Parent >= Children satisfied across all tree nodes.</li>"
            "<li><b>Total Elements:</b> %3 vulnerabilities</li>"
            "<li><b>Total Comparisons:</b> %4</li>"
            "<li><b>Total Swaps:</b> %5</li>"
            "<li><b>Last Operation:</b> %6 (Comparisons: %7, Swaps: %8)</li>"
            "<li><b>Theoretical Complexity:</b> Insert/Extract: O(log n) | Peek: O(1)</li>"
            "</ul>"
            "</div>"
            "<div style='background:#151f30;padding:12px;border-radius:6px;border:1px solid #24344d;margin-bottom:12px'>"
            "<h3 style='color:#38bdf8;margin:0 0 6px 0'>2. Custom Hash Table (Separate Chaining)</h3>"
            "<ul>"
            "<li><b>Current Load Factor:</b> %9 (Threshold: 0.75)</li>"
            "<li><b>Total Collisions Handled:</b> %10</li>"
            "<li><b>Dynamic Resizing Events (Rehashes):</b> %11</li>"
            "<li><b>Theoretical Complexity:</b> Search/Insert/Delete: O(1) average</li>"
            "</ul>"
            "</div>"
            "<div style='background:#151f30;padding:12px;border-radius:6px;border:1px solid #24344d;margin-bottom:12px'>"
            "<h3 style='color:#38bdf8;margin:0 0 6px 0'>3. Bidirectional Index Mapping (Index Callback)</h3>"
            "<p style='margin:0'>Every record in the Custom Hash Table tracks its live position in the Max-Heap via <code>heapIndex</code>, enabling dynamic O(log n) priority updates without linear scans.</p>"
            "</div>"
            "<div style='background:#151f30;padding:12px;border-radius:6px;border:1px solid #24344d;margin-bottom:12px'>"
            "<h3 style='color:#38bdf8;margin:0 0 6px 0'>4. Custom Sorting &amp; Binary Search Algorithms</h3>"
            "<ul>"
            "<li><b>Custom Merge Sort:</b> Sorts vulnerabilities descending by risk score in stable <b>O(n log n)</b> time (replaces <code>std::sort</code>).</li>"
            "<li><b>Custom Quick Sort (Median-of-Three):</b> Sorts vulnerability IDs in average <b>O(n log n)</b> time.</li>"
            "<li><b>Custom Binary Search:</b> Performs <b>O(log n)</b> ID lookup and threshold counting on sorted vulnerability arrays.</li>"
            "</ul>"
            "</div>"
            "<div style='background:#151f30;padding:12px;border-radius:6px;border:1px solid #24344d;margin-bottom:12px'>"
            "<h3 style='color:#38bdf8;margin:0 0 6px 0'>5. Custom Doubly Linked List, Queue &amp; Directed Graph</h3>"
            "<p style='margin:0'>From-scratch <code>CustomLinkedList&lt;T&gt;</code> &amp; <code>CustomQueue&lt;T&gt;</code> powering BFS blast-radius traversal in <code>CustomDirectedGraph</code> alongside Dijkstra and DFS.</p>"
            "</div>"
            "<h3 style='color:#00e5ff'>🌳 Max-Heap Visual Tree Hierarchy (Top 4 Levels):</h3>"
            "%12"
        ).arg(heapValid ? "#00e676" : "#ff1744",
              heapValid ? "VALID (100% Invariant Compliant)" : "INVALID",
              QString::number(count),
              QString::number(heapStats.totalComparisons),
              QString::number(heapStats.totalSwaps),
              QString::fromStdString(heapStats.lastOpName),
              QString::number(heapStats.lastOpComparisons),
              QString::number(heapStats.lastOpSwaps),
              QString::number(loadFactor, 'f', 2),
              QString::number(collisions),
              QString::number(rehashes),
              QString::fromStdString(treeHtml));
    }

    browser->setHtml(summaryHtml);
    layout->addWidget(browser);

    auto *btnBox = new QHBoxLayout();
    btnBox->addStretch();
    auto *btnClose = new QPushButton(trText("Close", "إغلاق"), dlg);
    btnClose->setObjectName("btnPrimary");
    connect(btnClose, &QPushButton::clicked, dlg, &QDialog::accept);
    btnBox->addWidget(btnClose);
    layout->addLayout(btnBox);

    dlg->exec();
}

void MainWindow::onOpenAboutClicked() {
    closeSideDrawer();
    const bool isAr = LanguageManager::instance().isArabic();
    auto *dlg = new QDialog(this);
    dlg->setWindowTitle(trText("About CyberGuard", "عن مشروع CyberGuard"));
    dlg->resize(640, 560);
    dlg->setLayoutDirection(isAr ? Qt::RightToLeft : Qt::LeftToRight);

    auto *layout = new QVBoxLayout(dlg);
    auto *browser = new QTextBrowser(dlg);
    browser->setStyleSheet("background-color: #0d131f; color: #e0e6ed; border: 1px solid #1f2d42; border-radius: 8px; padding: 14px;");

    QString aboutHtml;
    const QString uniBanner = QString(
        "<div style='background:#f8fafc;padding:12px 16px;border-radius:10px;text-align:center;"
        "margin-bottom:14px;border:2px solid #7c3aed;'>"
        "<img src=':/assets/innovation_university_logo.png' height='52' />"
        "<div style='color:#4c1d95;font-size:13px;font-weight:bold;margin-top:6px;'>%1</div>"
        "</div>").arg(isAr ? "جامعة الابتكار — Innovation University" : "Innovation University");

    if (isAr) {
        aboutHtml = uniBanner +
            "<h2 style='color:#00e5ff;margin-top:0'>🛡️ منصة CyberGuard الأكاديمية</h2>"
            "<p style='color:#94a3b8;font-size:13px'>مشروع مقرر دراسي وتقييم أكاديمي مقدم في <b>جامعة الابتكار (Innovation University)</b> لإدارة وتحديد أولويات الثغرات الأمنية باستخدام هياكل البيانات المتقدمة.</p>"
            "<hr style='border:1px solid #24344d;'/>"
            "<h3 style='color:#38bdf8'>📌 هياكل البيانات المصممة من الصفر (Zero STL Containers):</h3>"
            "<ul>"
            "<li><b>Binary Max-Heap مخصص:</b> يضمن استخراج الثغرة الأكثر خطورة في O(1) وتحديثات في O(log n).</li>"
            "<li><b>جدول تجزئة مخصص (Separate Chaining):</b> بحث سريع O(1) ومتكيف عبر إعادة التحجيم الديناميكي.</li>"
            "<li><b>رسم بياني موجه مخصص (Directed Graph):</b> مسارات الهجوم (Dijkstra) ومحاكاة الانتشار الجانبي (BFS) وكشف الحلقات (DFS).</li>"
            "</ul>"
            "<h3 style='color:#38bdf8'>⚙️ التقنيات والمعمارية:</h3>"
            "<ul>"
            "<li><b>اللغة:</b> C++17 القياسية</li>"
            "<li><b>واجهة المستخدم:</b> Qt6 Widgets (ثنائية اللغة مع دعم كامل للـ RTL)</li>"
            "<li><b>قاعدة البيانات:</b> SQLite (معمارية ثلاثية الطبقات 3-Tier)</li>"
            "<li><b>نظام البناء:</b> CMake + Ninja + MSVC Compiler</li>"
            "</ul>"
            "<div style='background:#151f30;padding:10px;border-radius:6px;border:1px solid #24344d;margin-top:10px;'>"
            "<b style='color:#00e5ff'>فريق العمل والأكاديميا:</b> جاهز للمناقشة والعرض الأكاديمي الشامل."
            "</div>";
    } else {
        aboutHtml = uniBanner +
            "<h2 style='color:#00e5ff;margin-top:0'>🛡️ CyberGuard Academic Platform</h2>"
            "<p style='color:#94a3b8;font-size:13px'>Academic course project developed for graded evaluation at <b>Innovation University</b> for vulnerability management and risk-driven prioritization using custom data structures.</p>"
            "<hr style='border:1px solid #24344d;'/>"
            "<h3 style='color:#38bdf8'>📌 From-Scratch Data Structures (Zero STL Containers):</h3>"
            "<ul>"
            "<li><b>Custom Binary Max-Heap:</b> Guarantees O(1) top-critical retrieval and O(log n) dynamic updates.</li>"
            "<li><b>Custom Hash Table (Separate Chaining):</b> O(1) average lookup with dynamic rehashing.</li>"
            "<li><b>Custom Directed Graph:</b> Least-resistance attack path (Dijkstra), blast radius (BFS), and cycle check (DFS).</li>"
            "</ul>"
            "<h3 style='color:#38bdf8'>⚙️ Technology Stack:</h3>"
            "<ul>"
            "<li><b>Core Language:</b> C++17 Standard</li>"
            "<li><b>GUI Framework:</b> Qt6 Widgets (Fully bilingual with RTL support)</li>"
            "<li><b>Persistence:</b> SQLite (3-Tier Layered Architecture)</li>"
            "<li><b>Build Toolchain:</b> CMake + Ninja + MSVC</li>"
            "</ul>"
            "<div style='background:#151f30;padding:10px;border-radius:6px;border:1px solid #24344d;margin-top:10px;'>"
            "<b style='color:#00e5ff'>Academic Evaluation Ready:</b> Complete with verification suites and live runtime metrics."
            "</div>";
    }

    browser->setHtml(aboutHtml);
    layout->addWidget(browser);

    auto *btnBox = new QHBoxLayout();
    btnBox->addStretch();
    auto *btnClose = new QPushButton(trText("Close", "إغلاق"), dlg);
    btnClose->setObjectName("btnPrimary");
    connect(btnClose, &QPushButton::clicked, dlg, &QDialog::accept);
    btnBox->addWidget(btnClose);
    layout->addLayout(btnBox);

    dlg->exec();
}

void MainWindow::applyCyberTheme() {
    const QString drawerTextAlign = LanguageManager::instance().isArabic() ? "right" : "left";
    setStyleSheet(QString(
        "QMainWindow { background-color: #0d131f; }"
        "QWidget { font-family: 'Segoe UI', Arial, sans-serif; color: #e0e6ed; }"
        "#titleLabel { font-size: 24px; font-weight: bold; color: #00e5ff; }"
        "#subtitleLabel { font-size: 13px; color: #8899ac; }"
        "#uniHeaderBadge { background-color: #f8fafc; border: 1px solid #8b5cf6; border-radius: 10px; }"
        "#drawerUniCard { background-color: #141e30; border: 1px solid #24344d; border-radius: 10px; margin-top: 6px; }"
        "#drawerUniCaption { font-size: 11px; font-weight: bold; color: #c4b5fd; }"
        "QPushButton#btnMenu { background-color: #151f30; border: 1px solid #24344d; border-radius: 8px; padding: 0px; }"
        "QPushButton#btnMenu:hover { background-color: #1d2b42; border: 1px solid #00e5ff; }"
        "QPushButton#btnMenu:pressed { background-color: #111a29; }"
        "#drawerBackdrop { background-color: rgba(4, 8, 15, 170); }"
        "#sideDrawer { background-color: #101827; border: 1px solid #1f2f46; }"
        "#drawerTitle { font-size: 16px; font-weight: bold; color: #00e5ff; }"
        "#drawerSectionLabel { font-size: 11px; font-weight: bold; color: #64748b; margin-top: 8px; margin-bottom: 2px; }"
        "#drawerDivider { background-color: #1e2d45; max-height: 1px; border: none; }"
        "QPushButton#btnCloseDrawer { background-color: transparent; color: #94a3b8; border: 1px solid transparent; border-radius: 6px; font-size: 15px; font-weight: bold; padding: 0px; text-align: center; }"
        "QPushButton#btnCloseDrawer:hover { background-color: #1e293b; color: #ffffff; border: 1px solid #334155; }"
        "#academicPanel { background-color: #111a29; border: 1px solid #1a273b; border-radius: 6px; }"
        "#academicLabel { font-size: 12px; font-weight: bold; color: #00e5ff; font-family: 'Consolas', monospace; }"
        "#kpiCard { background-color: #151f30; border: 1px solid #1f2d42; border-radius: 8px; }"
        "#kpiTitle { font-size: 12px; color: #94a3b8; font-weight: 500; text-transform: uppercase; }"
        "#kpiValue { font-size: 26px; font-weight: bold; margin-top: 4px; }"
        "#sevBarFrame { background-color: #111a29; border: 1px solid #1a273b; border-radius: 6px; }"
        "QMenu { background-color: #131c2b; border: 1px solid #24344d; color: #e0e6ed; padding: 4px; }"
        "QMenu::item { padding: 6px 20px; border-radius: 4px; }"
        "QMenu::item:selected { background-color: #1e3a5f; color: #00e5ff; }"
        "QMenu::separator { height: 1px; background: #1f2f46; margin: 4px 8px; }"
        "QLineEdit { background-color: #131c2b; border: 1px solid #24344d; border-radius: 6px; padding: 8px 12px; color: #ffffff; font-size: 13px; }"
        "QLineEdit:focus { border: 1px solid #00e5ff; }"
        "QComboBox { background-color: #131c2b; border: 1px solid #24344d; border-radius: 6px; padding: 6px 12px; color: #ffffff; }"
        "QPushButton#btnPrimary { background-color: #00b4d8; color: #ffffff; border: none; border-radius: 6px; padding: 8px 16px; font-weight: bold; font-size: 13px; }"
        "QPushButton#btnPrimary:hover { background-color: #00e5ff; color: #0b1320; }"
        "QPushButton#btnSecondary { background-color: #1b2638; color: #ccd6e0; border: 1px solid #2b3a50; border-radius: 6px; padding: 8px 16px; }"
        "QPushButton#btnSecondary:hover { background-color: #24334a; }"
        "QPushButton#btnAcademic { background-color: #142236; color: #38bdf8; border: 1px solid #1e3a5f; border-radius: 8px; padding: 10px 14px; font-weight: bold; font-size: 13px; text-align: %1; }"
        "QPushButton#btnAcademic:hover { background-color: #00b4d8; color: #0b1320; border-color: #00e5ff; }"
        "QPushButton#btnScanner { background-color: #06392c; color: #34d399; border: 1px solid #0d6e53; border-radius: 8px; padding: 10px 14px; font-weight: bold; font-size: 13px; text-align: %1; }"
        "QPushButton#btnScanner:hover { background-color: #10b981; color: #064e3b; border-color: #34d399; }"
        "QPushButton#btnFileScanner { background-color: #0b2d3d; color: #22d3ee; border: 1px solid #0891b2; border-radius: 8px; padding: 10px 14px; font-weight: bold; font-size: 13px; text-align: %1; }"
        "QPushButton#btnFileScanner:hover { background-color: #06b6d4; color: #082f49; border-color: #22d3ee; }"
        "QPushButton#btnDeviceScanner { background-color: #3f1219; color: #fda4af; border: 1px solid #be123c; border-radius: 8px; padding: 10px 14px; font-weight: bold; font-size: 13px; text-align: %1; }"
        "QPushButton#btnDeviceScanner:hover { background-color: #e11d48; color: #ffffff; border-color: #fb7185; }"
        "QPushButton#btnCveLookup { background-color: #172554; color: #93c5fd; border: 1px solid #1d4ed8; border-radius: 8px; padding: 10px 14px; font-weight: bold; font-size: 13px; text-align: %1; }"
        "QPushButton#btnCveLookup:hover { background-color: #2563eb; color: #ffffff; border-color: #60a5fa; }"
        "QPushButton#btnPathNav { background-color: #451e08; color: #fde68a; border: 1px solid #92400e; border-radius: 8px; padding: 10px 14px; font-weight: bold; font-size: 13px; text-align: %1; }"
        "QPushButton#btnPathNav:hover { background-color: #d97706; color: #ffffff; border-color: #f59e0b; }"
        "QPushButton#btnAudit { background-color: #221f58; color: #c084fc; border: 1px solid #5b21b6; border-radius: 8px; padding: 10px 14px; font-weight: bold; font-size: 13px; text-align: %1; }"
        "QPushButton#btnAudit:hover { background-color: #7e22ce; color: #ffffff; border-color: #a855f7; }"
        "QPushButton#btnPdf { background-color: #701a75; color: #f472b6; border: 1px solid #c026d3; border-radius: 6px; padding: 8px 14px; font-weight: bold; }"
        "QPushButton#btnPdf:hover { background-color: #c026d3; color: #ffffff; }"
        "QPushButton#btnCsv { background-color: #162438; color: #38bdf8; border: 1px solid #0284c7; border-radius: 6px; padding: 8px 12px; font-weight: bold; }"
        "QPushButton#btnCsv:hover { background-color: #0284c7; color: #ffffff; }"
        "QPushButton#btnLang { background-color: #162133; color: #38bdf8; border: 1px solid #1e3a5f; border-radius: 8px; padding: 10px 14px; font-weight: bold; font-size: 13px; text-align: %1; }"
        "QPushButton#btnLang:hover { background-color: #0284c7; color: #ffffff; border-color: #38bdf8; }"
        "QPushButton#btnAbout { background-color: #192038; color: #a78bfa; border: 1px solid #4c1d95; border-radius: 8px; padding: 10px 14px; font-weight: bold; font-size: 13px; text-align: %1; }"
        "QPushButton#btnAbout:hover { background-color: #8b5cf6; color: #ffffff; border-color: #a78bfa; }"
        "QTableWidget { background-color: #121a27; border: 1px solid #1f2b3e; border-radius: 6px; gridline-color: #1b2535; font-size: 13px; selection-background-color: #1c3354; }"
        "QHeaderView::section { background-color: #0f1622; color: #7f93aa; font-weight: bold; padding: 8px; border: none; border-bottom: 2px solid #1f2b3e; }"
        "QScrollBar:vertical { background: #0d131f; width: 10px; margin: 0; }"
        "QScrollBar::handle:vertical { background: #26364d; border-radius: 5px; min-height: 20px; }"
    ).arg(drawerTextAlign));
}

} // namespace CyberGuard

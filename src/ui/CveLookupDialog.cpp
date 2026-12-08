#include "CveLookupDialog.h"
#include "LanguageManager.h"
#include "../domain/VulnerabilityEngine.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QFrame>
#include <QMessageBox>
#include <QDate>

namespace CyberGuard {

CveLookupDialog::CveLookupDialog(QWidget *parent)
    : QDialog(parent), m_service(new CveLookupService(this)) {
    resize(920, 660);

    setupUi();
    applyTheme();
    setLanguage(LanguageManager::instance().isArabic());

    connect(m_service, &CveLookupService::resultsReady, this, &CveLookupDialog::onResultsReady);
    connect(m_service, &CveLookupService::lookupError, this, &CveLookupDialog::onLookupError);
}

QString CveLookupDialog::trText(const QString &en, const QString &ar) const {
    return m_isArabic ? ar : en;
}

void CveLookupDialog::setupUi() {
    auto *mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(20, 20, 20, 20);
    mainLayout->setSpacing(12);

    auto *headerLayout = new QVBoxLayout();
    headerLayout->setSpacing(4);
    m_titleLabel = new QLabel(this);
    m_titleLabel->setObjectName("dlgTitle");
    m_subtitleLabel = new QLabel(this);
    m_subtitleLabel->setObjectName("dlgSub");
    headerLayout->addWidget(m_titleLabel);
    headerLayout->addWidget(m_subtitleLabel);
    mainLayout->addLayout(headerLayout);

    // Search Card
    auto *searchCard = new QFrame(this);
    searchCard->setObjectName("cardFrame");
    auto *cardLayout = new QVBoxLayout(searchCard);
    cardLayout->setSpacing(10);

    auto *searchRow = new QHBoxLayout();
    m_searchInput = new QLineEdit(searchCard);
    m_btnSearch = new QPushButton(searchCard);
    m_btnSearch->setObjectName("btnPrimary");
    m_btnSearch->setCursor(Qt::PointingHandCursor);
    searchRow->addWidget(m_searchInput, 4);
    searchRow->addWidget(m_btnSearch, 1);
    cardLayout->addLayout(searchRow);

    auto *presetRow = new QHBoxLayout();
    m_lblPresets = new QLabel(searchCard);
    m_lblPresets->setStyleSheet("color: #7f93aa; font-size: 11px;");
    m_btnPresetLog4j = new QPushButton("CVE-2021-44228 (Log4j)", searchCard);
    m_btnPresetLog4j->setObjectName("btnSmall");
    m_btnPresetLog4j->setCursor(Qt::PointingHandCursor);
    m_btnPresetXz = new QPushButton("CVE-2024-3094 (XZ)", searchCard);
    m_btnPresetXz->setObjectName("btnSmall");
    m_btnPresetXz->setCursor(Qt::PointingHandCursor);
    m_btnPresetOpenssl = new QPushButton("OpenSSL", searchCard);
    m_btnPresetOpenssl->setObjectName("btnSmall");
    m_btnPresetOpenssl->setCursor(Qt::PointingHandCursor);

    presetRow->addWidget(m_lblPresets);
    presetRow->addWidget(m_btnPresetLog4j);
    presetRow->addWidget(m_btnPresetXz);
    presetRow->addWidget(m_btnPresetOpenssl);
    presetRow->addStretch();
    cardLayout->addLayout(presetRow);

    mainLayout->addWidget(searchCard);

    m_statusLabel = new QLabel(this);
    m_statusLabel->setStyleSheet("color: #00e5ff; font-weight: bold; font-size: 12px;");
    m_statusLabel->setVisible(false);
    m_progressBar = new QProgressBar(this);
    m_progressBar->setRange(0, 0);
    m_progressBar->setVisible(false);
    mainLayout->addWidget(m_statusLabel);
    mainLayout->addWidget(m_progressBar);

    // Results Table
    m_table = new QTableWidget(this);
    m_table->setColumnCount(5);
    m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->verticalHeader()->setVisible(false);
    mainLayout->addWidget(m_table, 3);

    // Details Browser
    m_detailsBrowser = new QTextBrowser(this);
    m_detailsBrowser->setOpenExternalLinks(true);
    m_detailsBrowser->setMaximumHeight(160);
    mainLayout->addWidget(m_detailsBrowser, 2);

    // Bottom Actions
    auto *bottomRow = new QHBoxLayout();
    m_btnRegister = new QPushButton(this);
    m_btnRegister->setObjectName("btnRegister");
    m_btnRegister->setCursor(Qt::PointingHandCursor);
    m_btnRegister->setEnabled(false);

    m_btnClose = new QPushButton(this);
    m_btnClose->setObjectName("btnSecondary");
    m_btnClose->setCursor(Qt::PointingHandCursor);

    bottomRow->addWidget(m_btnRegister, 2);
    bottomRow->addStretch(1);
    bottomRow->addWidget(m_btnClose, 1);
    mainLayout->addLayout(bottomRow);

    // Connections
    connect(m_btnSearch, &QPushButton::clicked, this, &CveLookupDialog::onSearchClicked);
    connect(m_searchInput, &QLineEdit::returnPressed, this, &CveLookupDialog::onSearchClicked);
    connect(m_btnPresetLog4j, &QPushButton::clicked, this, [this]() {
        m_searchInput->setText("CVE-2021-44228");
        onSearchClicked();
    });
    connect(m_btnPresetXz, &QPushButton::clicked, this, [this]() {
        m_searchInput->setText("CVE-2024-3094");
        onSearchClicked();
    });
    connect(m_btnPresetOpenssl, &QPushButton::clicked, this, [this]() {
        m_searchInput->setText("OpenSSL");
        onSearchClicked();
    });
    connect(m_table, &QTableWidget::itemSelectionChanged, this, &CveLookupDialog::onRowSelected);
    connect(m_btnRegister, &QPushButton::clicked, this, &CveLookupDialog::onRegisterCveClicked);
    connect(m_btnClose, &QPushButton::clicked, this, &QDialog::accept);
}

void CveLookupDialog::setLanguage(bool isArabic) {
    m_isArabic = isArabic;
    setLayoutDirection(isArabic ? Qt::RightToLeft : Qt::LeftToRight);

    setWindowTitle(trText(
        "CyberGuard - Live NVD CVE Intelligence Lookup",
        "CyberGuard - البحث المباشر في قاعدة بيانات الثغرات العالمية (NVD)"));

    m_titleLabel->setText(trText(
        "🔎 Live CVE Vulnerability Lookup (NIST NVD v2.0)",
        "🔎 فاحص الثغرات العالمية المباشر (NVD CVE Lookup)"));

    m_subtitleLabel->setText(trText(
        "Query real-time CVE advisories, CVSS v3.1 scores, and severity ratings directly from the National Vulnerability Database.",
        "استعلام فوري عن بيانات الثغرات العالمية ودرجات CVSS ومستوى الخطورة من قاعدة البيانات الوطنية للثغرات (NVD)."));

    m_searchInput->setPlaceholderText(trText(
        "Enter CVE ID (e.g. CVE-2021-44228) or keyword (e.g. Apache, OpenSSL)...",
        "أدخل رقم الثغرة (مثال: CVE-2021-44228) أو اسم برنامج (مثل: Apache, OpenSSL)..."));

    m_btnSearch->setText(trText("Search NVD", "بحث في NVD"));
    m_lblPresets->setText(trText("Quick Lookups:", "أمثلة سريعة:"));

    m_table->setHorizontalHeaderLabels(isArabic
        ? QStringList{"رقم CVE", "درجة CVSS", "الخطورة", "تاريخ النشر", "الوصف"}
        : QStringList{"CVE ID", "CVSS Score", "Severity", "Published", "Description"});

    m_btnRegister->setText(trText(
        "🛡️ Register Selected CVE in CyberGuard",
        "🛡️ تسجيل الثغرة المحددة في CyberGuard"));
    m_btnClose->setText(trText("Close", "إغلاق"));
}

void CveLookupDialog::onSearchClicked() {
    const QString query = m_searchInput->text().trimmed();
    if (query.isEmpty()) {
        QMessageBox::warning(this,
            trText("Input Required", "مطلوب إدخال"),
            trText("Please enter a CVE ID or software keyword.", "يرجى إدخال رقم CVE أو كلمة بحث."));
        return;
    }

    m_btnSearch->setEnabled(false);
    m_btnRegister->setEnabled(false);
    m_progressBar->setVisible(true);
    m_statusLabel->setVisible(true);
    m_statusLabel->setText(trText(
        "Querying NIST National Vulnerability Database (NVD)...",
        "جاري الاستعلام من قاعدة بيانات الثغرات الوطنية (NVD)..."));

    m_service->searchCve(query, m_isArabic);
}

void CveLookupDialog::onResultsReady(const std::vector<CveRecord> &records) {
    m_btnSearch->setEnabled(true);
    m_progressBar->setVisible(false);
    m_statusLabel->setVisible(false);

    m_records = records;
    m_table->setRowCount(0);
    m_detailsBrowser->clear();

    if (m_records.empty()) {
        m_detailsBrowser->setHtml(trText(
            "<p style='color:#94a3b8;'>No matching CVE records found in NVD.</p>",
            "<p style='color:#94a3b8;'>لم يتم العثور على ثغرات مطابقة في قاعدة بيانات NVD.</p>"));
        return;
    }

    for (const auto &r : m_records) {
        const int row = m_table->rowCount();
        m_table->insertRow(row);

        auto *idItem = new QTableWidgetItem(r.cveId);
        auto *scoreItem = new QTableWidgetItem(QString::number(r.cvssScore, 'f', 1));
        scoreItem->setTextAlignment(Qt::AlignCenter);
        auto *sevItem = new QTableWidgetItem(r.baseSeverity);
        auto *pubItem = new QTableWidgetItem(r.publishedDate);
        auto *descItem = new QTableWidgetItem(r.description);

        if (r.baseSeverity == "CRITICAL") {
            sevItem->setForeground(QColor("#f87171"));
        } else if (r.baseSeverity == "HIGH") {
            sevItem->setForeground(QColor("#fb923c"));
        } else if (r.baseSeverity == "MEDIUM") {
            sevItem->setForeground(QColor("#38bdf8"));
        } else {
            sevItem->setForeground(QColor("#34d399"));
        }

        m_table->setItem(row, 0, idItem);
        m_table->setItem(row, 1, scoreItem);
        m_table->setItem(row, 2, sevItem);
        m_table->setItem(row, 3, pubItem);
        m_table->setItem(row, 4, descItem);
    }

    m_table->selectRow(0);
}

void CveLookupDialog::onLookupError(const QString &error) {
    m_btnSearch->setEnabled(true);
    m_progressBar->setVisible(false);
    m_statusLabel->setVisible(false);
    QMessageBox::warning(this, trText("Lookup Failed", "فشل البحث"), error);
}

void CveLookupDialog::onRowSelected() {
    int row = m_table->currentRow();
    bool valid = (row >= 0 && row < static_cast<int>(m_records.size()));
    m_btnRegister->setEnabled(valid);
    if (!valid) return;

    const CveRecord &r = m_records[static_cast<size_t>(row)];
    QString dirAttr = m_isArabic ? "dir='rtl'" : "dir='ltr'";
    QString html = QString("<html %1><body %1 style='font-family:Segoe UI,sans-serif;color:#e0e6ed;line-height:1.5;'>").arg(dirAttr);
    html += QString("<div style='margin-bottom:6px;'><b style='color:#00e5ff;font-size:14px;' dir='ltr'>%1</b> &nbsp;|&nbsp; "
                    "<b>CVSS:</b> <span style='color:#fbbf24;'>%2 (%3)</span> &nbsp;|&nbsp; "
                    "<b>%4:</b> <span dir='ltr'>%5</span></div>")
        .arg(r.cveId.toHtmlEscaped(),
             QString::number(r.cvssScore, 'f', 1),
             r.baseSeverity.toHtmlEscaped(),
             trText("Published", "تاريخ النشر"),
             r.publishedDate.toHtmlEscaped());
    if (!r.vectorString.isEmpty()) {
        html += QString("<div style='margin-bottom:6px;'><b>Vector:</b> <code dir='ltr' style='color:#38bdf8;'>%1</code></div>")
            .arg(r.vectorString.toHtmlEscaped());
    }
    html += QString("<p dir='ltr' style='color:#cbd5e1;margin:4px 0;'>%1</p>").arg(r.description.toHtmlEscaped());
    if (!r.referenceUrl.isEmpty()) {
        html += QString("<div><b>%1:</b> <a href='%2' style='color:#38bdf8;'>%2</a></div>")
            .arg(trText("Reference", "المرجع"), r.referenceUrl.toHtmlEscaped());
    }
    html += "</body></html>";
    m_detailsBrowser->setHtml(html);
}

void CveLookupDialog::onRegisterCveClicked() {
    int row = m_table->currentRow();
    if (row < 0 || row >= static_cast<int>(m_records.size())) return;

    const CveRecord &r = m_records[static_cast<size_t>(row)];

    Vulnerability v;
    v.id = r.cveId.toStdString();
    QString shortTitle = r.description.left(80).trimmed();
    if (r.description.length() > 80) shortTitle += "...";
    v.title = QString("%1: %2").arg(r.cveId, shortTitle).toStdString();
    v.description = r.description.toStdString();

    if (r.baseSeverity == "CRITICAL") {
        v.severity = Severity::Critical;
        v.exposureScore = 5;
        v.exploitabilityScore = 5;
        v.slaDaysRemaining = 2;
    } else if (r.baseSeverity == "HIGH") {
        v.severity = Severity::High;
        v.exposureScore = 4;
        v.exploitabilityScore = 4;
        v.slaDaysRemaining = 7;
    } else if (r.baseSeverity == "MEDIUM") {
        v.severity = Severity::Medium;
        v.exposureScore = 3;
        v.exploitabilityScore = 2;
        v.slaDaysRemaining = 14;
    } else {
        v.severity = Severity::Low;
        v.exposureScore = 1;
        v.exploitabilityScore = 1;
        v.slaDaysRemaining = 30;
    }

    v.status = Status::New;
    v.owner = "Threat Intel Lead";
    v.affectedAssetId = "ASSET-001";
    v.proof = QString("CVSS=%1 (%2) | %3").arg(QString::number(r.cvssScore, 'f', 1), r.vectorString, r.referenceUrl).toStdString();
    v.discoveredDate = r.publishedDate.isEmpty()
        ? QDate::currentDate().toString("yyyy-MM-dd").toStdString()
        : r.publishedDate.toStdString();
    v.targetRemediationDate = QDate::currentDate().addDays(v.slaDaysRemaining).toString("yyyy-MM-dd").toStdString();

    VulnerabilityEngine::instance().registerVulnerability(v);
    emit cveRegisteredAsVulnerability();

    QMessageBox::information(this,
        trText("CVE Registered!", "تم تسجيل الثغرة!"),
        trText(
            QString("%1 (CVSS %2) has been registered and prioritized in CyberGuard's Binary Max-Heap & SQLite!")
                .arg(r.cveId, QString::number(r.cvssScore, 'f', 1)),
            QString("تم تسجيل الثغرة %1 (درجة CVSS %2) وترتيب أولويتها في الـ Binary Max-Heap وقاعدة البيانات!")
                .arg(r.cveId, QString::number(r.cvssScore, 'f', 1))));
}

void CveLookupDialog::applyTheme() {
    setStyleSheet(
        "QDialog { background-color: #0d131f; color: #e0e6ed; font-family: 'Segoe UI', Arial, sans-serif; }"
        "#dlgTitle { font-size: 20px; font-weight: bold; color: #00e5ff; }"
        "#dlgSub { font-size: 12px; color: #8899ac; }"
        "#cardFrame { background-color: #131c2b; border: 1px solid #1f2d42; border-radius: 8px; padding: 12px; }"
        "QLineEdit { background-color: #0f1622; border: 1px solid #24344d; border-radius: 6px; padding: 8px 12px; color: #ffffff; font-size: 13px; }"
        "QLineEdit:focus { border: 1px solid #00e5ff; }"
        "QPushButton#btnPrimary { background-color: #00b4d8; color: #0b1320; font-weight: bold; border: none; border-radius: 6px; padding: 8px 16px; font-size: 13px; }"
        "QPushButton#btnPrimary:hover { background-color: #00e5ff; }"
        "QPushButton#btnSecondary { background-color: #1b2638; color: #ccd6e0; border: 1px solid #2b3a50; border-radius: 6px; padding: 8px 16px; font-weight: bold; }"
        "QPushButton#btnSecondary:hover { background-color: #24334a; }"
        "QPushButton#btnRegister { background-color: #064e3b; color: #34d399; border: 1px solid #10b981; border-radius: 6px; padding: 8px 16px; font-weight: bold; font-size: 13px; }"
        "QPushButton#btnRegister:hover { background-color: #10b981; color: #064e3b; }"
        "QPushButton#btnRegister:disabled { background-color: #172723; color: #4b635b; border-color: #1f3b33; }"
        "QPushButton#btnSmall { background-color: #162438; color: #38bdf8; border: 1px solid #0284c7; border-radius: 4px; padding: 4px 10px; font-size: 11px; }"
        "QPushButton#btnSmall:hover { background-color: #0284c7; color: #ffffff; }"
        "QProgressBar { background-color: #121a27; border: 1px solid #1f2d42; border-radius: 4px; height: 8px; }"
        "QProgressBar::chunk { background-color: #00e5ff; border-radius: 3px; }"
        "QTableWidget { background-color: #121a27; border: 1px solid #1f2b3e; border-radius: 6px; gridline-color: #1b2535; font-size: 12px; selection-background-color: #1c3354; }"
        "QHeaderView::section { background-color: #0f1622; color: #7f93aa; font-weight: bold; padding: 8px; border: none; border-bottom: 2px solid #1f2b3e; }"
        "QTextBrowser { background-color: #101725; border: 1px solid #1f2b3e; border-radius: 6px; padding: 10px; }"
    );
}

} // namespace CyberGuard

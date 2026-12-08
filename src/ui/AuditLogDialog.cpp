#include "AuditLogDialog.h"
#include "LanguageManager.h"
#include "../persistence/DatabaseManager.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QFrame>

namespace CyberGuard {

AuditLogDialog::AuditLogDialog(QWidget *parent)
    : QDialog(parent) {
    resize(950, 600);

    setupUi();
    applyTheme();
    setLanguage(LanguageManager::instance().isArabic());
    reloadLogs();
}

QString AuditLogDialog::trText(const QString &en, const QString &ar) const {
    return m_isArabic ? ar : en;
}

QString AuditLogDialog::localizeAction(const QString &action) const {
    if (!m_isArabic) return action;
    if (action == "REGISTER_VULN") return "تسجيل ثغرة";
    if (action == "SEVERITY_UPDATE") return "تحديث الخطورة";
    if (action == "STATUS_CHANGE") return "تغيير الحالة";
    if (action == "SLA_UPDATE") return "تحديث مهلة SLA";
    if (action == "CSV_IMPORT") return "استيراد CSV";
    if (action == "CSV_EXPORT") return "تصدير CSV";
    if (action == "PDF_REPORT_GENERATED") return "إنشاء تقرير PDF";
    return action;
}

QString AuditLogDialog::localizeActor(const QString &actor) const {
    if (!m_isArabic) return actor;
    if (actor == "SecOps Engineer") return "مهندس العمليات الأمنية";
    if (actor == "SecOps Lead") return "قائد العمليات الأمنية";
    if (actor == "Remediation Lead") return "مسؤول المعالجة";
    if (actor == "System Monitor") return "مراقب النظام";
    if (actor == "Threat Intel Lead") return "قائد استخبارات التهديدات";
    if (actor == "System") return "النظام";
    return actor;
}

QString AuditLogDialog::localizeReason(const QString &reason) const {
    if (!m_isArabic) return reason;
    if (reason == "New vulnerability recorded in Binary Max-Heap") return "تسجيل ثغرة جديدة في Binary Max-Heap";
    if (reason == "Threat level adjustment") return "تعديل مستوى الخطورة";
    if (reason == "Remediation lifecycle progression") return "تحديث مسار دورة المعالجة";
    if (reason == "SLA countdown tracking") return "متابعة العد التنازلي لمهلة SLA";
    if (reason == "Academic compliance backup & reporting") return "نسخ احتياطي وتقارير الامتثال الأكاديمي";
    if (reason == "Batch ingest from external scanner/feed") return "استيراد مجمع من ماسح أو مصدر خارجي";
    if (reason == "Executive stakeholder threat briefing") return "تقرير تنفيذي لحالة التهديدات";
    return reason;
}

void AuditLogDialog::populateActionFilter(int keepIndex) {
    m_actionFilter->blockSignals(true);
    m_actionFilter->clear();

    struct ActionOption {
        const char *code;
        const char *en;
        const char *ar;
    };
    static const ActionOption options[] = {
        {"ALL", "All Actions", "جميع الإجراءات"},
        {"REGISTER_VULN", "REGISTER_VULN", "تسجيل ثغرة (REGISTER_VULN)"},
        {"SEVERITY_UPDATE", "SEVERITY_UPDATE", "تحديث الخطورة (SEVERITY_UPDATE)"},
        {"STATUS_CHANGE", "STATUS_CHANGE", "تغيير الحالة (STATUS_CHANGE)"},
        {"SLA_UPDATE", "SLA_UPDATE", "تحديث SLA (SLA_UPDATE)"},
        {"CSV_IMPORT", "CSV_IMPORT", "استيراد CSV (CSV_IMPORT)"},
        {"CSV_EXPORT", "CSV_EXPORT", "تصدير CSV (CSV_EXPORT)"},
        {"PDF_REPORT_GENERATED", "PDF_REPORT_GENERATED", "إنشاء تقرير PDF"}
    };

    for (const auto &opt : options) {
        m_actionFilter->addItem(trText(opt.en, opt.ar), QString::fromUtf8(opt.code));
    }
    m_actionFilter->setCurrentIndex((keepIndex >= 0 && keepIndex < m_actionFilter->count()) ? keepIndex : 0);
    m_actionFilter->blockSignals(false);
}

void AuditLogDialog::setupUi() {
    auto *mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(20, 20, 20, 20);
    mainLayout->setSpacing(14);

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

    // Toolbar
    auto *toolbarLayout = new QHBoxLayout();
    toolbarLayout->setSpacing(10);

    m_searchEdit = new QLineEdit(this);
    toolbarLayout->addWidget(m_searchEdit, 3);

    m_actionFilter = new QComboBox(this);
    populateActionFilter();
    toolbarLayout->addWidget(m_actionFilter, 2);

    m_btnRefresh = new QPushButton(this);
    m_btnRefresh->setObjectName("btnRefresh");
    toolbarLayout->addWidget(m_btnRefresh, 1);

    m_countLabel = new QLabel(this);
    m_countLabel->setStyleSheet("color: #00e5ff; font-weight: bold; font-size: 13px;");
    toolbarLayout->addWidget(m_countLabel);

    mainLayout->addLayout(toolbarLayout);

    // Table
    m_table = new QTableWidget(this);
    m_table->setColumnCount(6);
    m_table->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->verticalHeader()->setVisible(false);

    mainLayout->addWidget(m_table);

    // Connections
    connect(m_searchEdit, &QLineEdit::textChanged, this, &AuditLogDialog::onFilterChanged);
    connect(m_actionFilter, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &AuditLogDialog::onFilterChanged);
    connect(m_btnRefresh, &QPushButton::clicked, this, &AuditLogDialog::reloadLogs);
}

void AuditLogDialog::setLanguage(bool isArabic) {
    m_isArabic = isArabic;
    setLayoutDirection(isArabic ? Qt::RightToLeft : Qt::LeftToRight);

    setWindowTitle(trText(
        "CyberGuard - Security Audit Trail & Event Ledger",
        "CyberGuard - سجل التدقيق الأمني وسجل الأحداث"));

    m_titleLabel->setText(trText(
        "Security Audit Trail & Immutable Ledger",
        "سجل التدقيق الأمني والسجل غير القابل للتغيير"));

    m_subtitleLabel->setText(trText(
        "Cryptographically tracked and timestamped lifecycle events across Binary Max-Heap, SQLite, and User Operations.",
        "أحداث دورة الحياة المتتبعة والمؤرخة عبر Binary Max-Heap و SQLite وعمليات المستخدم."));

    m_searchEdit->setPlaceholderText(trText(
        "Search in details, actor, or reason...",
        "بحث في التفاصيل أو المنفذ أو السبب..."));

    m_btnRefresh->setText(trText("Refresh Ledger", "تحديث السجل"));

    if (m_isArabic) {
        m_table->setHorizontalHeaderLabels({
            "#", "الوقت", "المنفذ", "الإجراء", "تفاصيل العملية", "السبب / المبرر"
        });
    } else {
        m_table->setHorizontalHeaderLabels({
            "ID", "Timestamp", "Actor / Performed By", "Action Event", "Operation Details", "Reason / Audit Justification"
        });
    }

    populateActionFilter(m_actionFilter->currentIndex());
    onFilterChanged();
}

void AuditLogDialog::reloadLogs() {
    m_cachedLogs = DatabaseManager::instance().getAllAuditLogs();
    onFilterChanged();
}

void AuditLogDialog::onFilterChanged() {
    m_table->setRowCount(0);
    QString text = m_searchEdit->text();
    QString actionCode = m_actionFilter->currentData().toString();
    if (actionCode.isEmpty()) actionCode = "ALL";

    int matchedCount = 0;
    for (const auto& entry : m_cachedLogs) {
        QString rawAction = QString::fromStdString(entry.action);
        QString dispAction = localizeAction(rawAction);
        QString rawActor = QString::fromStdString(entry.performedBy);
        QString dispActor = localizeActor(rawActor);
        QString rawDetails = QString::fromStdString(entry.details);
        QString rawReason = QString::fromStdString(entry.reason);
        QString dispReason = localizeReason(rawReason);

        bool matchesAction = (actionCode == "ALL" || rawAction == actionCode);
        bool matchesSearch = text.isEmpty() ||
            rawActor.contains(text, Qt::CaseInsensitive) ||
            dispActor.contains(text, Qt::CaseInsensitive) ||
            rawAction.contains(text, Qt::CaseInsensitive) ||
            dispAction.contains(text, Qt::CaseInsensitive) ||
            rawDetails.contains(text, Qt::CaseInsensitive) ||
            rawReason.contains(text, Qt::CaseInsensitive) ||
            dispReason.contains(text, Qt::CaseInsensitive);

        if (matchesAction && matchesSearch) {
            int row = m_table->rowCount();
            m_table->insertRow(row);

            auto *idItem = new QTableWidgetItem(QString("#%1").arg(entry.id));
            auto *tsItem = new QTableWidgetItem(QString::fromStdString(entry.timestamp));
            auto *actorItem = new QTableWidgetItem(dispActor);
            auto *actionItem = new QTableWidgetItem(dispAction);
            auto *detailsItem = new QTableWidgetItem(rawDetails);
            auto *reasonItem = new QTableWidgetItem(dispReason);

            // Visual Styling per action
            if (entry.action == "REGISTER_VULN") {
                actionItem->setForeground(QColor("#00e5ff"));
            } else if (entry.action == "SEVERITY_UPDATE") {
                actionItem->setForeground(QColor("#ff9100"));
            } else if (entry.action == "STATUS_CHANGE") {
                actionItem->setForeground(QColor("#00e676"));
            } else if (entry.action == "CSV_IMPORT" || entry.action == "CSV_EXPORT") {
                actionItem->setForeground(QColor("#38bdf8"));
            } else if (entry.action == "PDF_REPORT_GENERATED") {
                actionItem->setForeground(QColor("#a855f7"));
            }

            m_table->setItem(row, 0, idItem);
            m_table->setItem(row, 1, tsItem);
            m_table->setItem(row, 2, actorItem);
            m_table->setItem(row, 3, actionItem);
            m_table->setItem(row, 4, detailsItem);
            m_table->setItem(row, 5, reasonItem);

            matchedCount++;
        }
    }

    if (m_countLabel) {
        m_countLabel->setText(trText(
            QString("Events: %1 / %2").arg(matchedCount).arg(m_cachedLogs.size()),
            QString("الأحداث: %1 / %2").arg(matchedCount).arg(m_cachedLogs.size())));
    }
}

void AuditLogDialog::applyTheme() {
    setStyleSheet(
        "QDialog { background-color: #0d131f; color: #e0e6ed; font-family: 'Segoe UI', Arial, sans-serif; }"
        "#dlgTitle { font-size: 20px; font-weight: bold; color: #00e5ff; }"
        "#dlgSub { font-size: 12px; color: #8899ac; }"
        "QLineEdit { background-color: #121a27; border: 1px solid #1f2b3e; border-radius: 6px; padding: 7px 12px; color: #ffffff; font-size: 13px; }"
        "QLineEdit:focus { border: 1px solid #00e5ff; }"
        "QComboBox { background-color: #121a27; border: 1px solid #1f2b3e; border-radius: 6px; padding: 6px 12px; color: #ffffff; }"
        "QPushButton#btnRefresh { background-color: #1b2638; color: #ccd6e0; border: 1px solid #2b3a50; border-radius: 6px; padding: 7px 14px; font-weight: bold; }"
        "QPushButton#btnRefresh:hover { background-color: #24334a; color: #00e5ff; }"
        "QTableWidget { background-color: #121a27; border: 1px solid #1f2b3e; border-radius: 6px; gridline-color: #1b2535; font-size: 12px; selection-background-color: #1c3354; }"
        "QHeaderView::section { background-color: #0f1622; color: #7f93aa; font-weight: bold; padding: 8px; border: none; border-bottom: 2px solid #1f2b3e; }"
        "QScrollBar:vertical { background: #0d131f; width: 10px; margin: 0; }"
        "QScrollBar::handle:vertical { background: #26364d; border-radius: 5px; min-height: 20px; }"
    );
}

} // namespace CyberGuard

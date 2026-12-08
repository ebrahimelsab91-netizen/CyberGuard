#pragma once
#include <QDialog>
#include <QTableWidget>
#include <QLineEdit>
#include <QComboBox>
#include <QPushButton>
#include <QLabel>
#include <vector>
#include "../domain/models/AuditLog.h"

namespace CyberGuard {

class AuditLogDialog : public QDialog {
    Q_OBJECT

public:
    explicit AuditLogDialog(QWidget *parent = nullptr);
    ~AuditLogDialog() override = default;

    void setLanguage(bool isArabic);

private slots:
    void reloadLogs();
    void onFilterChanged();

private:
    void setupUi();
    void applyTheme();
    QString trText(const QString &en, const QString &ar) const;
    QString localizeAction(const QString &action) const;
    QString localizeActor(const QString &actor) const;
    QString localizeReason(const QString &reason) const;
    void populateActionFilter(int keepIndex = 0);

    QLabel *m_titleLabel = nullptr;
    QLabel *m_subtitleLabel = nullptr;
    QTableWidget *m_table = nullptr;
    QLineEdit *m_searchEdit = nullptr;
    QComboBox *m_actionFilter = nullptr;
    QPushButton *m_btnRefresh = nullptr;
    QLabel *m_countLabel = nullptr;

    bool m_isArabic = false;
    std::vector<AuditEntry> m_cachedLogs;
};

} // namespace CyberGuard

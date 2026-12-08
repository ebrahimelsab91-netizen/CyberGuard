#pragma once
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QProgressBar>
#include <QTableWidget>
#include <QTextBrowser>
#include <vector>
#include "../domain/CveLookupService.h"

namespace CyberGuard {

class CveLookupDialog : public QDialog {
    Q_OBJECT

public:
    explicit CveLookupDialog(QWidget *parent = nullptr);
    ~CveLookupDialog() override = default;

    void setLanguage(bool isArabic);

signals:
    void cveRegisteredAsVulnerability();

private slots:
    void onSearchClicked();
    void onResultsReady(const std::vector<CveRecord> &records);
    void onLookupError(const QString &error);
    void onRowSelected();
    void onRegisterCveClicked();

private:
    void setupUi();
    void applyTheme();
    QString trText(const QString &en, const QString &ar) const;

    QLabel *m_titleLabel = nullptr;
    QLabel *m_subtitleLabel = nullptr;
    QLineEdit *m_searchInput = nullptr;
    QPushButton *m_btnSearch = nullptr;
    QLabel *m_lblPresets = nullptr;
    QPushButton *m_btnPresetLog4j = nullptr;
    QPushButton *m_btnPresetXz = nullptr;
    QPushButton *m_btnPresetOpenssl = nullptr;

    QProgressBar *m_progressBar = nullptr;
    QLabel *m_statusLabel = nullptr;
    QTableWidget *m_table = nullptr;
    QTextBrowser *m_detailsBrowser = nullptr;

    QPushButton *m_btnRegister = nullptr;
    QPushButton *m_btnClose = nullptr;

    CveLookupService *m_service = nullptr;
    std::vector<CveRecord> m_records;
    bool m_isArabic = false;
};

} // namespace CyberGuard

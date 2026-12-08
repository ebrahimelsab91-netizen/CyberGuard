#pragma once
#include <QMainWindow>
#include <QTableWidget>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QComboBox>
#include <QFrame>
#include <QPropertyAnimation>
#include <vector>
#include "../domain/models/Vulnerability.h"

namespace CyberGuard {

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override = default;

protected:
    void resizeEvent(QResizeEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    bool eventFilter(QObject *watched, QEvent *event) override;

private slots:
    void refreshTable();
    void onSearchChanged(const QString &text);
    void onFilterSeverityChanged(int index);
    void onAddNewVulnerabilityClicked();
    void onRowSelected(int row, int column);
    void onTableContextMenu(const QPoint &pos);
    void onRunAcademicVerification();
    void onOpenUrlScannerClicked();
    void onOpenFileScannerClicked();
    void onOpenDeviceScannerClicked();
    void onOpenCveLookupClicked();
    void onExportCsvClicked();
    void onImportCsvClicked();
    void onGeneratePdfReportClicked();
    void onOpenAuditLogClicked();
    void onOpenAttackPathClicked();
    void onToggleLanguageClicked();
    void onOpenAboutClicked();
    void toggleSideDrawer();
    void openSideDrawer();
    void closeSideDrawer();

private:
    void setupUi();
    void setupSideDrawer(QWidget *central);
    void updateSideDrawerGeometry(bool animate = false);
    void applyCyberTheme();
    void updateKpiStats();
    void updateLanguage();
    QString trText(const QString &en, const QString &ar) const;

    static constexpr int DRAWER_WIDTH = 290;

    QLabel *m_titleLabel = nullptr;
    QLabel *m_subtitleLabel = nullptr;
    QFrame *m_uniHeaderBadge = nullptr;
    QPushButton *m_btnMenu = nullptr;

    // Side Drawer Navigation
    QWidget *m_drawerBackdrop = nullptr;
    QFrame *m_sideDrawer = nullptr;
    QLabel *m_drawerTitleLabel = nullptr;
    QLabel *m_drawerToolsSectionLabel = nullptr;
    QLabel *m_drawerSystemSectionLabel = nullptr;
    QLabel *m_drawerPrefsSectionLabel = nullptr;
    QLabel *m_drawerUniLabel = nullptr;
    QPushButton *m_btnCloseDrawer = nullptr;
    QPropertyAnimation *m_drawerAnim = nullptr;
    bool m_drawerOpen = false;

    QPushButton *m_btnVerify = nullptr;
    QPushButton *m_btnUrlScanner = nullptr;
    QPushButton *m_btnFileScanner = nullptr;
    QPushButton *m_btnDeviceScanner = nullptr;
    QPushButton *m_btnCveLookup = nullptr;
    QPushButton *m_btnAttackPath = nullptr;
    QPushButton *m_btnAuditLog = nullptr;
    QPushButton *m_btnAbout = nullptr;
    QPushButton *m_btnLangSwitch = nullptr;

    QLabel *m_lblTotalTitle = nullptr;
    QLabel *m_lblCriticalTitle = nullptr;
    QLabel *m_lblInProgressTitle = nullptr;
    QLabel *m_lblFixedTitle = nullptr;

    // Severity Distribution Bar
    QWidget *m_sevBarCrit = nullptr;
    QWidget *m_sevBarHigh = nullptr;
    QWidget *m_sevBarMed = nullptr;
    QWidget *m_sevBarLow = nullptr;
    QLabel *m_sevDistLegend = nullptr;

    QPushButton *m_btnImportCsv = nullptr;
    QPushButton *m_btnExportCsv = nullptr;
    QPushButton *m_btnPdf = nullptr;
    QPushButton *m_btnNew = nullptr;
    QPushButton *m_btnRefresh = nullptr;

    QTableWidget *m_table = nullptr;
    QLineEdit *m_searchEdit = nullptr;
    QComboBox *m_severityFilter = nullptr;
    QLabel *m_totalCountLabel = nullptr;
    QLabel *m_criticalCountLabel = nullptr;
    QLabel *m_inProgressCountLabel = nullptr;
    QLabel *m_fixedCountLabel = nullptr;

    // Academic Data Structures Live Indicators
    QLabel *m_heapRootLabel = nullptr;
    QLabel *m_hashTableMetricsLabel = nullptr;

    std::vector<Vulnerability> m_cachedVulns;
};

} // namespace CyberGuard

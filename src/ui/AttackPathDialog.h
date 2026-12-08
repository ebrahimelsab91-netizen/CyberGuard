#pragma once
#include <QDialog>
#include <QComboBox>
#include <QPushButton>
#include <QTextBrowser>
#include <QLabel>
#include <QGraphicsView>
#include <QGraphicsScene>
#include <vector>
#include <string>
#include <set>
#include "../domain/models/Asset.h"
#include "../data_structs/CustomDirectedGraph.h"

namespace CyberGuard {

class AttackPathDialog : public QDialog {
    Q_OBJECT

public:
    explicit AttackPathDialog(QWidget *parent = nullptr);
    ~AttackPathDialog() override = default;

    void setLanguage(bool isArabic);
    void selectSourceAsset(const QString &assetId);

protected:
    void resizeEvent(QResizeEvent *event) override;

private slots:
    void onSimulateBlastRadius();
    void onFindAttackPath();
    void onAddNewConnection();

private:
    enum class ViewMode { Welcome, BlastRadius, AttackPath };

    void setupUi();
    void applyTheme();
    void populateAssetSelectors();
    void updateStatusBanner();
    void renderWelcomeMessage();
    void renderTopologyGraph(const std::string &sourceId = "",
                             const std::string &targetId = "",
                             const std::set<std::string> &highlightedNodes = {},
                             const std::vector<AttackStep> &highlightedSteps = {});
    QString trText(const QString &en, const QString &ar) const;

    QLabel *m_titleLabel = nullptr;
    QLabel *m_subtitleLabel = nullptr;
    QLabel *m_lblSource = nullptr;
    QLabel *m_lblTarget = nullptr;
    QComboBox *m_comboSource = nullptr;
    QComboBox *m_comboTarget = nullptr;
    QPushButton *m_btnBlastRadius = nullptr;
    QPushButton *m_btnAttackPath = nullptr;
    QPushButton *m_btnAddEdge = nullptr;
    QGraphicsView *m_graphView = nullptr;
    QGraphicsScene *m_graphScene = nullptr;
    QTextBrowser *m_resultDisplay = nullptr;
    QLabel *m_statusLabel = nullptr;

    bool m_isArabic = false;
    ViewMode m_viewMode = ViewMode::Welcome;
    std::vector<Asset> m_assets;
    std::string m_lastSourceId;
    std::string m_lastTargetId;
    std::set<std::string> m_lastHighlightedNodes;
    std::vector<AttackStep> m_lastHighlightedSteps;
};

} // namespace CyberGuard

#include "AttackPathDialog.h"
#include "LanguageManager.h"
#include "../domain/VulnerabilityEngine.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QInputDialog>
#include <QMessageBox>
#include <QSplitter>
#include <QGraphicsRectItem>
#include <QGraphicsTextItem>
#include <QGraphicsPathItem>
#include <QGraphicsPolygonItem>
#include <QPainterPath>
#include <QResizeEvent>
#include <QMap>
#include <cmath>
#include <algorithm>

namespace CyberGuard {

AttackPathDialog::AttackPathDialog(QWidget *parent)
    : QDialog(parent) {
    resize(1080, 720);

    setupUi();
    applyTheme();
    populateAssetSelectors();
    setLanguage(LanguageManager::instance().isArabic());
}

QString AttackPathDialog::trText(const QString &en, const QString &ar) const {
    return m_isArabic ? ar : en;
}

void AttackPathDialog::setupUi() {
    auto *mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(22, 20, 22, 20);
    mainLayout->setSpacing(16);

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

    // Controls Card
    auto *controlsFrame = new QFrame(this);
    controlsFrame->setObjectName("cardFrame");
    auto *controlsLayout = new QVBoxLayout(controlsFrame);
    controlsLayout->setSpacing(12);

    auto *selectRow = new QHBoxLayout();
    selectRow->setSpacing(16);

    // Source Selector
    auto *sourceBox = new QVBoxLayout();
    m_lblSource = new QLabel(controlsFrame);
    m_lblSource->setStyleSheet("font-weight: bold; color: #ff5252;");
    m_comboSource = new QComboBox(controlsFrame);
    sourceBox->addWidget(m_lblSource);
    sourceBox->addWidget(m_comboSource);
    selectRow->addLayout(sourceBox, 1);

    // Target Selector
    auto *targetBox = new QVBoxLayout();
    m_lblTarget = new QLabel(controlsFrame);
    m_lblTarget->setStyleSheet("font-weight: bold; color: #ffd600;");
    m_comboTarget = new QComboBox(controlsFrame);
    targetBox->addWidget(m_lblTarget);
    targetBox->addWidget(m_comboTarget);
    selectRow->addLayout(targetBox, 1);

    controlsLayout->addLayout(selectRow);

    // Buttons Row
    auto *buttonsRow = new QHBoxLayout();
    buttonsRow->setSpacing(10);

    m_btnBlastRadius = new QPushButton(controlsFrame);
    m_btnBlastRadius->setObjectName("btnBlast");

    m_btnAttackPath = new QPushButton(controlsFrame);
    m_btnAttackPath->setObjectName("btnPath");

    m_btnAddEdge = new QPushButton(controlsFrame);
    m_btnAddEdge->setObjectName("btnEdge");

    buttonsRow->addWidget(m_btnBlastRadius, 2);
    buttonsRow->addWidget(m_btnAttackPath, 2);
    buttonsRow->addWidget(m_btnAddEdge, 1);
    controlsLayout->addLayout(buttonsRow);

    mainLayout->addWidget(controlsFrame);

    // Status / Integrity Banner
    m_statusLabel = new QLabel(this);
    m_statusLabel->setObjectName("statusBanner");
    mainLayout->addWidget(m_statusLabel);

    // Split View: Interactive Topology Graph (Left) + Analysis Report (Right)
    auto *splitter = new QSplitter(Qt::Horizontal, this);
    splitter->setChildrenCollapsible(false);

    m_graphScene = new QGraphicsScene(this);
    m_graphView = new QGraphicsView(m_graphScene, this);
    m_graphView->setObjectName("topologyView");
    m_graphView->setRenderHint(QPainter::Antialiasing, true);
    m_graphView->setRenderHint(QPainter::TextAntialiasing, true);
    m_graphView->setLayoutDirection(Qt::LeftToRight);
    m_graphView->setDragMode(QGraphicsView::ScrollHandDrag);
    m_graphView->setMinimumWidth(460);

    m_resultDisplay = new QTextBrowser(this);
    m_resultDisplay->setOpenExternalLinks(false);
    m_resultDisplay->setMinimumWidth(420);

    splitter->addWidget(m_graphView);
    splitter->addWidget(m_resultDisplay);
    splitter->setStretchFactor(0, 5);
    splitter->setStretchFactor(1, 5);
    mainLayout->addWidget(splitter, 1);

    // Connections
    connect(m_btnBlastRadius, &QPushButton::clicked, this, &AttackPathDialog::onSimulateBlastRadius);
    connect(m_btnAttackPath, &QPushButton::clicked, this, &AttackPathDialog::onFindAttackPath);
    connect(m_btnAddEdge, &QPushButton::clicked, this, &AttackPathDialog::onAddNewConnection);
}

void AttackPathDialog::setLanguage(bool isArabic) {
    m_isArabic = isArabic;
    setLayoutDirection(isArabic ? Qt::RightToLeft : Qt::LeftToRight);

    setWindowTitle(trText(
        "CyberGuard - Attack Path & Blast Radius Simulator (Custom Directed Graph)",
        "CyberGuard - محاكي مسار الهجوم ونطاق الاختراق (الرسم البياني الموجه)"));

    m_titleLabel->setText(trText(
        "Network Attack Path & Blast Radius Simulator",
        "محاكي مسار الهجوم ونطاق الاختراق الشبكي"));

    m_subtitleLabel->setText(trText(
        "Simulate lateral movement, compromise propagation (BFS), and critical attack vectors (Dijkstra) across custom network topology.",
        "محاكاة الحركة الجانبية وانتشار الاختراق (BFS) ومسارات الهجوم الحرجة (Dijkstra) عبر طوبولوجيا الشبكة المخصصة."));

    m_lblSource->setText(trText(
        "Compromised Entry Point (Patient Zero):",
        "نقطة الدخول المخترقة (Patient Zero):"));

    m_lblTarget->setText(trText(
        "Crown Jewel Target (Critical Asset):",
        "الهدف الحساس (الأصل الحرج):"));

    m_btnBlastRadius->setText(trText(
        "Simulate Lateral Blast Radius (BFS)",
        "محاكاة نطاق الاختراق الجانبي (BFS)"));

    m_btnAttackPath->setText(trText(
        "Find Critical Attack Vector (Dijkstra)",
        "إيجاد مسار الهجوم الحرج (Dijkstra)"));

    m_btnAddEdge->setText(trText(
        "+ Connect New Network Edge",
        "+ إضافة اتصال شبكي جديد"));

    updateStatusBanner();

    if (m_viewMode == ViewMode::Welcome) {
        renderWelcomeMessage();
    } else if (m_viewMode == ViewMode::BlastRadius) {
        onSimulateBlastRadius();
    } else if (m_viewMode == ViewMode::AttackPath) {
        onFindAttackPath();
    }
}

void AttackPathDialog::populateAssetSelectors() {
    int prevSource = m_comboSource->currentIndex();
    int prevTarget = m_comboTarget->currentIndex();

    m_comboSource->clear();
    m_comboTarget->clear();
    m_assets = VulnerabilityEngine::instance().getAllAssets();

    for (const auto& a : m_assets) {
        QString itemText = QString("%1 - %2 (%3)").arg(
            QString::fromStdString(a.id),
            QString::fromStdString(a.name),
            QString::fromStdString(a.ipOrHostname)
        );
        m_comboSource->addItem(itemText, QString::fromStdString(a.id));
        m_comboTarget->addItem(itemText, QString::fromStdString(a.id));
    }

    if (prevSource >= 0 && prevSource < m_comboSource->count()) {
        m_comboSource->setCurrentIndex(prevSource);
    }
    if (prevTarget >= 0 && prevTarget < m_comboTarget->count()) {
        m_comboTarget->setCurrentIndex(prevTarget);
    } else if (m_comboTarget->count() > 3) {
        m_comboTarget->setCurrentIndex(3);
    }

    updateStatusBanner();
    m_viewMode = ViewMode::Welcome;
    renderWelcomeMessage();
    renderTopologyGraph();
}

void AttackPathDialog::selectSourceAsset(const QString &assetId) {
    if (assetId.isEmpty()) return;
    int idx = m_comboSource->findData(assetId);
    if (idx >= 0) {
        m_comboSource->setCurrentIndex(idx);
        onSimulateBlastRadius();
    }
}

void AttackPathDialog::resizeEvent(QResizeEvent *event) {
    QDialog::resizeEvent(event);
    if (m_graphView && m_graphScene && !m_graphScene->items().isEmpty()) {
        m_graphView->fitInView(m_graphScene->itemsBoundingRect().adjusted(-28, -28, 28, 28), Qt::KeepAspectRatio);
    }
}

void AttackPathDialog::renderTopologyGraph(const std::string &sourceId,
                                           const std::string &targetId,
                                           const std::set<std::string> &highlightedNodes,
                                           const std::vector<AttackStep> &highlightedSteps) {
    if (!m_graphScene || !m_graphView) return;

    m_lastSourceId = sourceId;
    m_lastTargetId = targetId;
    m_lastHighlightedNodes = highlightedNodes;
    m_lastHighlightedSteps = highlightedSteps;

    m_graphScene->clear();
    const auto &graph = VulnerabilityEngine::instance().getTopologyGraph();
    const auto nodeIds = graph.getAllNodeIds();
    if (nodeIds.empty()) return;

    constexpr qreal centerX = 300.0;
    constexpr qreal centerY = 230.0;
    constexpr qreal radiusX = 210.0;
    constexpr qreal radiusY = 155.0;
    constexpr qreal nodeW = 148.0;
    constexpr qreal nodeH = 54.0;
    constexpr qreal pi = 3.14159265358979323846;

    QMap<QString, QPointF> positions;
    const int n = static_cast<int>(nodeIds.size());
    for (int i = 0; i < n; ++i) {
        double angle = -pi * 0.75 + (2.0 * pi * i) / std::max(1, n);
        qreal x = centerX + radiusX * std::cos(angle);
        qreal y = centerY + radiusY * std::sin(angle);
        positions[QString::fromStdString(nodeIds[i])] = QPointF(x, y);
    }

    auto isStepHighlighted = [&highlightedSteps, &sourceId, &highlightedNodes, this](const std::string &fromId, const std::string &toId, int port) {
        for (const auto &s : highlightedSteps) {
            if (s.fromAssetId == fromId && s.toAssetId == toId && s.port == port) {
                return true;
            }
        }
        if (m_viewMode == ViewMode::BlastRadius && !sourceId.empty()) {
            bool fromIn = (fromId == sourceId) || (highlightedNodes.count(fromId) > 0);
            bool toIn = (highlightedNodes.count(toId) > 0);
            if (fromIn && toIn) return true;
        }
        return false;
    };

    auto clipToRectBorder = [](const QPointF &fromCenter, const QPointF &toCenter, qreal w, qreal h) -> QPointF {
        qreal dx = fromCenter.x() - toCenter.x();
        qreal dy = fromCenter.y() - toCenter.y();
        qreal scale = std::max(std::abs(dx) / (w * 0.5), std::abs(dy) / (h * 0.5));
        if (scale <= 0.0001) return toCenter;
        return QPointF(toCenter.x() + dx / scale, toCenter.y() + dy / scale);
    };

    // Draw Edges first (behind nodes)
    for (const auto &fromId : nodeIds) {
        const GraphNode *node = graph.getNode(fromId);
        if (!node) continue;
        QPointF pFrom = positions.value(QString::fromStdString(fromId));

        for (const auto &edge : node->edges) {
            QPointF pTo = positions.value(QString::fromStdString(edge.targetAssetId));
            if (pFrom == pTo) continue;

            bool active = isStepHighlighted(fromId, edge.targetAssetId, edge.port);

            QPointF startPt = clipToRectBorder(pTo, pFrom, nodeW, nodeH);
            QPointF endPt = clipToRectBorder(pFrom, pTo, nodeW, nodeH);

            QPointF delta = endPt - startPt;
            qreal len = std::hypot(delta.x(), delta.y());
            if (len < 1.0) continue;

            // Slight perpendicular offset so bidirectional edges don't overlap
            QPointF normal(-delta.y() / len, delta.x() / len);
            QPointF ctrlPt = (startPt + endPt) * 0.5 + normal * 18.0;

            QPainterPath path(startPt);
            path.quadTo(ctrlPt, endPt);

            QColor edgeColor = active
                ? (m_viewMode == ViewMode::AttackPath ? QColor("#ffd600") : QColor("#ff5252"))
                : QColor("#334155");
            QPen pen(edgeColor, active ? 3.0 : 1.6);
            auto *pathItem = m_graphScene->addPath(path, pen);
            pathItem->setZValue(active ? 2 : 1);

            // Arrowhead tangent at endPt (from ctrlPt -> endPt)
            QPointF tanVec = endPt - ctrlPt;
            qreal tanLen = std::hypot(tanVec.x(), tanVec.y());
            if (tanLen > 0.1) {
                QPointF dir(tanVec.x() / tanLen, tanVec.y() / tanLen);
                QPointF perp(-dir.y(), dir.x());
                qreal arrowLen = active ? 11.0 : 8.5;
                qreal arrowWidth = active ? 5.5 : 4.2;

                QPolygonF arrowPoly;
                arrowPoly << endPt
                          << (endPt - dir * arrowLen + perp * arrowWidth)
                          << (endPt - dir * arrowLen - perp * arrowWidth);
                auto *arrowItem = m_graphScene->addPolygon(arrowPoly, QPen(edgeColor), QBrush(edgeColor));
                arrowItem->setZValue(active ? 3 : 1);
            }

            // Protocol:Port label near curve midpoint
            QPointF midPt = path.pointAtPercent(0.5);
            QString lblText = QString("%1:%2").arg(QString::fromStdString(edge.protocol)).arg(edge.port);
            auto *lbl = m_graphScene->addText(lblText);
            QFont lf("Consolas", 8, active ? QFont::Bold : QFont::Normal);
            lbl->setFont(lf);
            lbl->setDefaultTextColor(active ? QColor("#ffffff") : QColor("#94a3b8"));
            QRectF br = lbl->boundingRect();
            QPointF lblPos(midPt.x() - br.width() * 0.5, midPt.y() - br.height() * 0.5);

            auto *bgRect = m_graphScene->addRect(QRectF(lblPos, br.size()),
                QPen(active ? edgeColor : QColor("#1e293b"), 1.0),
                QBrush(QColor("#0d131f")));
            bgRect->setZValue(active ? 4 : 2);
            lbl->setPos(lblPos);
            lbl->setZValue(active ? 5 : 3);
        }
    }

    // Draw Asset Nodes
    for (const auto &id : nodeIds) {
        const GraphNode *node = graph.getNode(id);
        if (!node) continue;
        QPointF center = positions.value(QString::fromStdString(id));
        QRectF rect(center.x() - nodeW * 0.5, center.y() - nodeH * 0.5, nodeW, nodeH);

        bool isSource = (!sourceId.empty() && id == sourceId);
        bool isTarget = (!targetId.empty() && id == targetId);
        bool isHighlighted = (highlightedNodes.count(id) > 0);

        QColor fill("#151f30");
        QColor border("#2b3f5c");
        qreal borderWidth = 1.6;

        if (isSource) {
            fill = QColor("#3f1219");
            border = QColor("#ff1744");
            borderWidth = 2.8;
        } else if (isTarget) {
            fill = QColor("#3a2e08");
            border = QColor("#ffd600");
            borderWidth = 2.8;
        } else if (isHighlighted) {
            fill = QColor("#3a1c0a");
            border = QColor("#f97316");
            borderWidth = 2.4;
        } else if (node->criticality == AssetCriticality::MissionCritical) {
            border = QColor("#991b1b");
        }

        QPainterPath boxPath;
        boxPath.addRoundedRect(rect, 8, 8);
        auto *boxItem = m_graphScene->addPath(boxPath, QPen(border, borderWidth), QBrush(fill));
        boxItem->setZValue(10);

        QString idStr = QString::fromStdString(node->assetId);
        QString nameStr = QString::fromStdString(node->assetName);
        if (nameStr.length() > 21) nameStr = nameStr.left(19) + "..";

        auto *textItem = m_graphScene->addText("");
        textItem->setHtml(QString(
            "<div style='text-align:center; width:%1px;'>"
            "<div style='color:%2; font-weight:bold; font-size:10px; font-family:Consolas,monospace;'>%3</div>"
            "<div style='color:#e2e8f0; font-size:9px; margin-top:2px;'>%4</div>"
            "</div>")
            .arg(static_cast<int>(nodeW - 12))
            .arg(isSource ? "#ff8a80" : (isTarget ? "#ffe57f" : "#38bdf8"),
                 idStr.toHtmlEscaped(),
                 nameStr.toHtmlEscaped()));
        textItem->setTextWidth(nodeW - 12);
        QRectF tr = textItem->boundingRect();
        textItem->setPos(center.x() - tr.width() * 0.5, center.y() - tr.height() * 0.5);
        textItem->setZValue(11);
    }

    m_graphView->fitInView(m_graphScene->itemsBoundingRect().adjusted(-28, -28, 28, 28), Qt::KeepAspectRatio);
}

void AttackPathDialog::updateStatusBanner() {
    const auto& graph = VulnerabilityEngine::instance().getTopologyGraph();
    bool hasCycle = graph.detectNetworkCycles();
    QString cycleStatus = hasCycle
        ? trText("Loop/Cycle Detected", "تم اكتشاف حلقة/دورة شبكية")
        : trText("Clean Directed Graph (No Critical Cycles)", "رسم بياني موجه سليم (لا توجد دورات حرجة)");

    m_statusLabel->setText(trText(
        QString("Topology Status: %1 Nodes | %2 Network Edges | Network Cycles: %3"),
        QString("حالة الطوبولوجيا: %1 عقدة | %2 اتصال شبكي | الدورات الشبكية: %3"))
        .arg(graph.getNodeCount())
        .arg(graph.getEdgeCount())
        .arg(cycleStatus)
    );
}

void AttackPathDialog::renderWelcomeMessage() {
    if (m_isArabic) {
        m_resultDisplay->setHtml(
            "<html dir='rtl'><body dir='rtl' style='font-family: Segoe UI, sans-serif; color: #94a3b8; font-size: 13px; line-height: 1.7;'>"
            "<h3 style='color: #00e5ff; margin-top: 0;'>🛡️ مرحباً بك في محلل التهديدات المدعوم بالرسم البياني</h3>"
            "<p>يقوم هذا المحرك بتمثيل البنية التحتية للمؤسسة على هيئة <b>رسم بياني موجه مخصص (Adjacency List)</b> "
            "لمحاكاة الحركة الجانبية للمهاجمين دون الاعتماد على مكتبات خارجية.</p>"
            "<ul>"
            "<li><b>نطاق الاختراق (BFS):</b> يستخدم خوارزمية البحث بالعرض أولاً لرسم كل الخوادم والأنظمة التي يمكن للمهاجم الوصول إليها انطلاقاً من نقطة الاختراق.</li>"
            "<li><b>مسار الهجوم الحرج (Dijkstra):</b> يستخدم خوارزمية ديكسترا لأقصر مسار لإيجاد المسار الأقل مقاومة نحو أصولك الحرجة.</li>"
            "</ul>"
            "<p>اختر <b>نقطة الدخول المخترقة</b> واضغط على أحد أزرار التحليل أعلاه.</p>"
            "</body></html>"
        );
    } else {
        m_resultDisplay->setHtml(
            "<html dir='ltr'><body dir='ltr' style='font-family: Segoe UI, sans-serif; color: #94a3b8; font-size: 13px; line-height: 1.6;'>"
            "<h3 style='color: #00e5ff; margin-top: 0;'>🛡️ Welcome to the Graph-Powered Threat Analyzer</h3>"
            "<p>This engine models your corporate IT/OT infrastructure as a <b>Custom Directed Graph (Adjacency List)</b> "
            "to simulate adversary lateral movement without relying on external libraries.</p>"
            "<ul>"
            "<li><b>Blast Radius (BFS):</b> Uses Breadth-First Search to map every downstream server an attacker can pivot to from the entry point.</li>"
            "<li><b>Attack Vector (Dijkstra):</b> Uses Dijkstra's Shortest Path algorithm to find the line of least resistance toward your critical crown jewels.</li>"
            "</ul>"
            "<p>Select a <b>Compromised Entry Point</b> and click one of the analysis buttons above.</p>"
            "</body></html>"
        );
    }
}

void AttackPathDialog::onSimulateBlastRadius() {
    QString srcId = m_comboSource->currentData().toString();
    if (srcId.isEmpty()) return;

    m_viewMode = ViewMode::BlastRadius;
    auto infected = VulnerabilityEngine::instance().calculateBlastRadius(srcId.toStdString());
    auto* srcNode = VulnerabilityEngine::instance().getTopologyGraph().getNode(srcId.toStdString());

    std::set<std::string> infectedSet(infected.begin(), infected.end());
    renderTopologyGraph(srcId.toStdString(), "", infectedSet, {});

    QString dirAttr = m_isArabic ? "dir='rtl'" : "dir='ltr'";
    QString alignAttr = m_isArabic ? "right" : "left";
    QString borderSide = m_isArabic ? "border-right" : "border-left";

    QString html;
    html += QString("<html %1><body %1 style='font-family: Segoe UI, sans-serif; color: #e2e8f0; line-height: 1.6;'>").arg(dirAttr);
    html += QString("<h2 style='color: #ff5252; margin-top: 0;'>%1</h2>")
        .arg(trText("Adversary Lateral Movement & Blast Radius (BFS Traversal)",
                    "الحركة الجانبية للمهاجم ونطاق الاختراق (خوارزمية BFS)"));

    html += QString("<p style='font-size: 14px;'><b>%1</b> <span dir='ltr' style='color: #00e5ff; font-weight: bold;'>%2 - %3</span></p>")
        .arg(trText("Patient Zero (Entry Point):", "نقطة الدخول المخترقة (Patient Zero):"),
             srcId, srcNode ? QString::fromStdString(srcNode->assetName) : "");

    html += QString("<p><b>%1</b> <span style='color: #ff5252; font-size: 16px; font-weight: bold;'>%2</span></p>")
        .arg(trText("Total Reachable / Compromised Systems:", "إجمالي الأنظمة المعرضة للوصول / الاختراق:"),
             trText(QString("%1 Assets"), QString("%1 أصل")).arg(infected.size()));

    if (infected.empty()) {
        html += QString("<div style='background-color: #1a273b; %1: 4px solid #10b981; padding: 12px; border-radius: 4px;'>").arg(borderSide);
        html += QString("<b style='color: #10b981;'>%1</b> %2")
            .arg(trText("Contained Isolation:", "عزل محكم:"),
                 trText("This asset has no outgoing network connections. An attacker cannot move laterally from this host.",
                        "هذا الأصل لا يمتلك أي اتصالات شبكية صادرة. لا يمكن للمهاجم الانتقال جانبياً من هذا المضيف."));
        html += "</div>";
    } else {
        html += "<table style='width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px;'>";
        html += QString("<tr style='background-color: #1f2b3e; color: #00e5ff; text-align: %1;'>").arg(alignAttr);
        html += QString("<th style='padding: 8px;'>%1</th><th style='padding: 8px;'>%2</th><th style='padding: 8px;'>%3</th><th style='padding: 8px;'>%4</th><th style='padding: 8px;'>%5</th>")
            .arg(trText("Hop #", "القفزة #"),
                 trText("Asset ID", "معرف الأصل"),
                 trText("Asset Name", "اسم الأصل"),
                 trText("Criticality", "الأهمية"),
                 trText("Impact Level", "مستوى التأثير"));
        html += "</tr>";

        int hop = 1;
        for (const auto& aId : infected) {
            auto* node = VulnerabilityEngine::instance().getTopologyGraph().getNode(aId);
            QString name = node ? QString::fromStdString(node->assetName) : trText("Unknown", "غير معروف");
            QString crit = trText("Medium", "متوسطة");
            QString badgeColor = "#0284c7";
            bool isMissionCritical = false;
            if (node) {
                if (node->criticality == AssetCriticality::MissionCritical) {
                    isMissionCritical = true;
                    crit = trText("MISSION CRITICAL", "حرج للغاية");
                    badgeColor = "#dc2626";
                } else if (node->criticality == AssetCriticality::High) {
                    crit = trText("HIGH", "عالية");
                    badgeColor = "#ea580c";
                } else if (node->criticality == AssetCriticality::Low) {
                    crit = trText("LOW", "منخفضة");
                    badgeColor = "#16a34a";
                }
            }

            QString impactText = isMissionCritical
                ? trText("CATASTROPHIC", "كارثي")
                : trText("Compromised", "معرض للاختراق");

            html += "<tr style='border-bottom: 1px solid #1e293b;'>";
            html += QString("<td style='padding: 8px; font-weight: bold; color: #f59e0b;'>%1</td>")
                .arg(trText(QString("Hop +%1"), QString("قفزة +%1")).arg(hop++));
            html += QString("<td style='padding: 8px;'><code dir='ltr' style='color: #38bdf8;'>%1</code></td>").arg(QString::fromStdString(aId));
            html += QString("<td style='padding: 8px;'><b>%1</b></td>").arg(name);
            html += QString("<td style='padding: 8px;'><span style='background-color: %1; color: #ffffff; padding: 2px 6px; border-radius: 4px; font-size: 10px;'>%2</span></td>").arg(badgeColor, crit);
            html += QString("<td style='padding: 8px; color: #ef4444;'>%1</td>").arg(impactText);
            html += "</tr>";
        }
        html += "</table>";
    }

    html += "<div style='margin-top: 18px; padding: 10px; background-color: #111a29; border: 1px solid #1e293b; border-radius: 6px; font-size: 11px; color: #7f93aa;'>";
    html += trText(
        "<b>Academic Algorithm Metric:</b> Executed Breadth-First Search (BFS) in <code>O(V + E)</code> time complexity using dynamic queue traversal. Visited set prevents duplicate cycles.",
        "<b>المقياس الأكاديمي للخوارزمية:</b> تم تنفيذ البحث بالعرض أولاً (BFS) بتعقيد زمني <code dir='ltr'>O(V + E)</code> باستخدام قائمة انتظار ديناميكية ومجموعة زيارة لمنع التكرار.");
    html += "</div></body></html>";

    m_resultDisplay->setHtml(html);
}

void AttackPathDialog::onFindAttackPath() {
    QString srcId = m_comboSource->currentData().toString();
    QString targetId = m_comboTarget->currentData().toString();

    if (srcId.isEmpty() || targetId.isEmpty()) return;

    if (srcId == targetId) {
        QMessageBox::warning(this,
            trText("Invalid Target", "هدف غير صالح"),
            trText("Compromised Entry Point and Crown Jewel Target cannot be the same asset.",
                   "لا يمكن أن تكون نقطة الدخول المخترقة والهدف الحساس نفس الأصل."));
        return;
    }

    m_viewMode = ViewMode::AttackPath;
    auto result = VulnerabilityEngine::instance().findCriticalAttackPath(srcId.toStdString(), targetId.toStdString());

    std::set<std::string> pathSet(result.assetSequence.begin(), result.assetSequence.end());
    renderTopologyGraph(srcId.toStdString(), targetId.toStdString(), pathSet, result.pathFound ? result.steps : std::vector<AttackStep>{});

    auto* srcNode = VulnerabilityEngine::instance().getTopologyGraph().getNode(srcId.toStdString());
    auto* targetNode = VulnerabilityEngine::instance().getTopologyGraph().getNode(targetId.toStdString());

    QString dirAttr = m_isArabic ? "dir='rtl'" : "dir='ltr'";
    QString borderSide = m_isArabic ? "border-right" : "border-left";
    QString arrow = m_isArabic ? "←" : "➔";

    QString html;
    html += QString("<html %1><body %1 style='font-family: Segoe UI, sans-serif; color: #e2e8f0; line-height: 1.6;'>").arg(dirAttr);
    html += QString("<h2 style='color: #ffd600; margin-top: 0;'>%1</h2>")
        .arg(trText("Least-Resistance Critical Attack Vector (Dijkstra)",
                    "مسار الهجوم الحرج الأقل مقاومة (خوارزمية Dijkstra)"));

    html += QString("<p style='font-size: 13px;'><b>%1</b> <code dir='ltr' style='color: #ff5252;'>%2 (%3)</code> %4 <b>%5</b> <code dir='ltr' style='color: #ffd600;'>%6 (%7)</code></p>")
        .arg(trText("Vector Origin:", "نقطة الانطلاق:"),
             srcId, srcNode ? QString::fromStdString(srcNode->assetName) : "",
             arrow,
             trText("Crown Jewel Target:", "الهدف الحرج:"),
             targetId, targetNode ? QString::fromStdString(targetNode->assetName) : "");

    if (!result.pathFound) {
        html += QString("<div style='background-color: #1a273b; %1: 4px solid #10b981; padding: 14px; border-radius: 4px; margin-top: 10px;'>").arg(borderSide);
        html += QString("<b style='color: #10b981; font-size: 14px;'>%1</b><br/>")
            .arg(trText("🛡️ Zero Reachability (Target Safe):", "🛡️ وصول صفري (الهدف محمي):"));
        html += trText(
            "No viable network path exists from the compromised entry point to the crown jewel target. Network segmentation is effectively blocking adversary lateral progression.",
            "لا يوجد مسار شبكي يصل من نقطة الدخول المخترقة إلى الهدف الحساس. تجزئة الشبكة تمنع التقدم الجانبي للمهاجم بفاعلية.");
        html += "</div>";
    } else {
        html += QString("<p><b>%1</b> <span style='color: #00e5ff; font-weight: bold;'>%2</span> %3</p>")
            .arg(trText("Total Attack Vector Resistance Cost:", "إجمالي تكلفة مقاومة المسار:"),
                 QString::number(result.totalPathCost, 'f', 2),
                 trText("(Lower score = easier exploit pathway)", "(القيمة الأقل تعني مسار استغلال أسهل)"));

        html += QString("<h3 style='color: #00e5ff; margin-bottom: 8px;'>%1</h3>")
            .arg(trText("Step-by-Step Lateral Movement Progression:", "تفاصيل خطوات الانتقال الجانبي:"));

        int stepNum = 1;
        for (const auto& step : result.steps) {
            auto* fromN = VulnerabilityEngine::instance().getTopologyGraph().getNode(step.fromAssetId);
            auto* toN = VulnerabilityEngine::instance().getTopologyGraph().getNode(step.toAssetId);

            html += "<div style='background-color: #131c2b; border: 1px solid #1f2d42; border-radius: 6px; padding: 10px 14px; margin-bottom: 8px;'>";
            html += QString("<div style='font-size: 13px; font-weight: bold; color: #f59e0b;'>%1</div>")
                .arg(trText(QString("Step %1: Pivot from %2 to %3"),
                            QString("الخطوة %1: الانتقال من %2 إلى %3"))
                     .arg(stepNum++)
                     .arg(QString::fromStdString(step.fromAssetId),
                          QString::fromStdString(step.toAssetId)));

            html += "<div style='font-size: 12px; color: #94a3b8; margin-top: 4px;'>"
                + trText(
                    QString("<b>Source:</b> %1 &bull; <b>Destination:</b> %2 &bull; <b>Protocol:</b> <span style='color: #38bdf8;'>%3 (Port %4)</span> &bull; <b>Friction Weight:</b> %5"),
                    QString("<b>المصدر:</b> %1 &bull; <b>الوجهة:</b> %2 &bull; <b>البروتوكول:</b> <span style='color: #38bdf8;'>%3 (المنفذ %4)</span> &bull; <b>وزن الصعوبة:</b> %5"))
                .arg(fromN ? QString::fromStdString(fromN->assetName) : "",
                     toN ? QString::fromStdString(toN->assetName) : "",
                     QString::fromStdString(step.protocol),
                     QString::number(step.port),
                     QString::number(step.weight, 'f', 1))
                + "</div>";
            html += "</div>";
        }

        // Recommended Security Action
        html += "<div style='background-color: #27161b; border: 1px solid #b91c1c; border-radius: 6px; padding: 12px; margin-top: 14px;'>";
        html += QString("<b style='color: #f87171;'>%1</b><br/>")
            .arg(trText("🛡️ Prescribed Security Countermeasure (Kill Chain Severing):",
                        "🛡️ الإجراء الأمني الموصى به (قطع سلسلة الهجوم):"));
        if (!result.steps.empty()) {
            const auto& firstStep = result.steps[0];
            html += trText(
                QString("Immediately enforce firewall ACLs or isolate port <b>%1 (%2)</b> between <code>%3</code> and <code>%4</code> to break the lateral movement chain at Step 1."),
                QString("قم فوراً بتفعيل قواعد الجدار الناري (ACL) أو عزل المنفذ <b>%1 (%2)</b> بين <code dir='ltr'>%3</code> و <code dir='ltr'>%4</code> لكسر سلسلة الحركة الجانبية من الخطوة الأولى."))
                .arg(QString::number(firstStep.port), QString::fromStdString(firstStep.protocol),
                     QString::fromStdString(firstStep.fromAssetId), QString::fromStdString(firstStep.toAssetId));
        }
        html += "</div>";
    }

    html += "<div style='margin-top: 18px; padding: 10px; background-color: #111a29; border: 1px solid #1e293b; border-radius: 6px; font-size: 11px; color: #7f93aa;'>";
    html += trText(
        "<b>Academic Algorithm Metric:</b> Executed Dijkstra's Shortest Path Algorithm in <code>O((V + E) log V)</code>. Reconstructed optimal path backwards using parent pointers.",
        "<b>المقياس الأكاديمي للخوارزمية:</b> تم تنفيذ خوارزمية Dijkstra لأقصر مسار بتعقيد <code dir='ltr'>O((V + E) log V)</code> وإعادة بناء المسار الأمثل عكسياً.");
    html += "</div></body></html>";

    m_resultDisplay->setHtml(html);
}

void AttackPathDialog::onAddNewConnection() {
    bool ok = false;
    QStringList assetIds;
    for (const auto& a : m_assets) {
        assetIds << QString::fromStdString(a.id);
    }

    QString edgeDlgTitle = trText("Connect Network Edge", "ربط اتصال شبكي جديد");

    QString fromAsset = QInputDialog::getItem(this, edgeDlgTitle,
        trText("Source Asset ID:", "معرف أصل المصدر:"), assetIds, 0, false, &ok);
    if (!ok) return;

    QString toAsset = QInputDialog::getItem(this, edgeDlgTitle,
        trText("Destination Asset ID:", "معرف أصل الوجهة:"), assetIds, 1, false, &ok);
    if (!ok) return;

    if (fromAsset == toAsset) {
        QMessageBox::warning(this,
            trText("Invalid Connection", "اتصال غير صالح"),
            trText("Cannot connect an asset to itself.", "لا يمكن ربط الأصل بنفسه."));
        return;
    }

    QString protocol = QInputDialog::getText(this,
        trText("Protocol", "البروتوكول"),
        trText("Service Protocol (e.g. SSH, HTTPS, MySQL):", "بروتوكول الخدمة (مثال: SSH, HTTPS, MySQL):"),
        QLineEdit::Normal, "HTTPS", &ok);
    if (!ok || protocol.trimmed().isEmpty()) return;

    int port = QInputDialog::getInt(this,
        trText("Port Number", "رقم المنفذ"),
        trText("Port Number (1 - 65535):", "رقم المنفذ (1 - 65535):"),
        443, 1, 65535, 1, &ok);
    if (!ok) return;

    double weight = QInputDialog::getDouble(this,
        trText("Friction Weight", "وزن الصعوبة"),
        trText("Exploit Friction Weight (0.1 = Easy, 5.0 = Hard):", "معامل صعوبة الاستغلال (0.1 = سهل، 5.0 = صعب):"),
        1.5, 0.1, 10.0, 1, &ok);
    if (!ok) return;

    if (VulnerabilityEngine::instance().addNetworkEdge(fromAsset.toStdString(), toAsset.toStdString(),
                                                      protocol.toStdString(), port, weight)) {
        populateAssetSelectors();
        QMessageBox::information(this,
            trText("Connection Established", "تم إنشاء الاتصال"),
            trText(
                QString("Successfully established network topology edge from %1 to %2 on port %3!"),
                QString("تم إنشاء اتصال شبكي جديد من %1 إلى %2 على المنفذ %3 بنجاح!"))
            .arg(fromAsset, toAsset, QString::number(port)));
    } else {
        QMessageBox::warning(this,
            trText("Error", "خطأ"),
            trText("Edge already exists or could not be saved.", "الاتصال موجود بالفعل أو تعذر حفظه."));
    }
}

void AttackPathDialog::applyTheme() {
    setStyleSheet(
        "QDialog { background-color: #0d131f; color: #e0e6ed; font-family: 'Segoe UI', Arial, sans-serif; }"
        "#dlgTitle { font-size: 20px; font-weight: bold; color: #00e5ff; }"
        "#dlgSub { font-size: 12px; color: #8899ac; }"
        "#cardFrame { background-color: #121a27; border: 1px solid #1f2b3e; border-radius: 8px; padding: 14px; }"
        "#statusBanner { background-color: #101926; border: 1px solid #1a273b; border-radius: 4px; padding: 6px 12px; color: #38bdf8; font-weight: bold; font-size: 12px; }"
        "QComboBox { background-color: #0f1622; border: 1px solid #24344d; border-radius: 6px; padding: 7px 12px; color: #ffffff; font-size: 13px; }"
        "QPushButton#btnBlast { background-color: #7f1d1d; color: #fca5a5; border: 1px solid #dc2626; border-radius: 6px; padding: 8px 14px; font-weight: bold; font-size: 13px; }"
        "QPushButton#btnBlast:hover { background-color: #dc2626; color: #ffffff; }"
        "QPushButton#btnPath { background-color: #78350f; color: #fde68a; border: 1px solid #d97706; border-radius: 6px; padding: 8px 14px; font-weight: bold; font-size: 13px; }"
        "QPushButton#btnPath:hover { background-color: #d97706; color: #ffffff; }"
        "QPushButton#btnEdge { background-color: #1e293b; color: #38bdf8; border: 1px solid #0284c7; border-radius: 6px; padding: 8px 14px; font-weight: bold; font-size: 12px; }"
        "QPushButton#btnEdge:hover { background-color: #0284c7; color: #ffffff; }"
        "QGraphicsView#topologyView { background-color: #0b111c; border: 1px solid #1f2b3e; border-radius: 6px; }"
        "QTextBrowser { background-color: #0f1622; border: 1px solid #1f2b3e; border-radius: 6px; padding: 14px; }"
    );
}

} // namespace CyberGuard

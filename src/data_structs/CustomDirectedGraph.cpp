#include "CustomDirectedGraph.h"
#include "CustomLinkedList.h"
#include <algorithm>
#include <limits>

namespace CyberGuard {

CustomDirectedGraph::CustomDirectedGraph() {}

void CustomDirectedGraph::clear() {
    m_nodes.clear();
}

int CustomDirectedGraph::findNodeIndex(const std::string& assetId) const {
    for (size_t i = 0; i < m_nodes.size(); ++i) {
        if (m_nodes[i].assetId == assetId) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

bool CustomDirectedGraph::hasNode(const std::string& assetId) const {
    return findNodeIndex(assetId) != -1;
}

bool CustomDirectedGraph::addNode(const std::string& assetId, const std::string& assetName, AssetCriticality crit) {
    if (hasNode(assetId)) return false;

    GraphNode node;
    node.assetId = assetId;
    node.assetName = assetName;
    node.criticality = crit;
    m_nodes.push_back(node);
    return true;
}

bool CustomDirectedGraph::addEdge(const std::string& fromAssetId, const std::string& toAssetId,
                                  const std::string& protocol, int port, double riskWeight) {
    int fromIdx = findNodeIndex(fromAssetId);
    int toIdx = findNodeIndex(toAssetId);

    if (fromIdx == -1 || toIdx == -1) return false;

    // Check if edge already exists
    for (const auto& edge : m_nodes[fromIdx].edges) {
        if (edge.targetAssetId == toAssetId && edge.port == port) {
            return false;
        }
    }

    GraphEdge edge;
    edge.targetAssetId = toAssetId;
    edge.protocol = protocol;
    edge.port = port;
    edge.riskWeight = (riskWeight <= 0.0) ? 1.0 : riskWeight;

    m_nodes[fromIdx].edges.push_back(edge);
    return true;
}

const GraphNode* CustomDirectedGraph::getNode(const std::string& assetId) const {
    int idx = findNodeIndex(assetId);
    if (idx != -1) return &m_nodes[idx];
    return nullptr;
}

std::vector<std::string> CustomDirectedGraph::getAllNodeIds() const {
    std::vector<std::string> ids;
    ids.reserve(m_nodes.size());
    for (const auto& n : m_nodes) {
        ids.push_back(n.assetId);
    }
    return ids;
}

size_t CustomDirectedGraph::getEdgeCount() const {
    size_t count = 0;
    for (const auto& n : m_nodes) {
        count += n.edges.size();
    }
    return count;
}

// 1. Blast Radius via Breadth-First Search (BFS)
std::vector<std::string> CustomDirectedGraph::calculateBlastRadius(const std::string& compromisedAssetId) const {
    std::vector<std::string> blastRadius;
    int startIdx = findNodeIndex(compromisedAssetId);
    if (startIdx == -1) return blastRadius;

    std::vector<bool> visited(m_nodes.size(), false);
    CustomQueue<int> q;

    visited[startIdx] = true;
    q.enqueue(startIdx);

    while (!q.empty()) {
        int currentIdx = q.dequeue();

        for (const auto& edge : m_nodes[currentIdx].edges) {
            int neighborIdx = findNodeIndex(edge.targetAssetId);
            if (neighborIdx != -1 && !visited[neighborIdx]) {
                visited[neighborIdx] = true;
                blastRadius.push_back(m_nodes[neighborIdx].assetId);
                q.enqueue(neighborIdx);
            }
        }
    }

    return blastRadius;
}

// 2. Critical Attack Path via Dijkstra's Algorithm
AttackPathResult CustomDirectedGraph::findCriticalAttackPath(const std::string& sourceAssetId,
                                                             const std::string& targetAssetId) const {
    AttackPathResult result;
    result.pathFound = false;

    int srcIdx = findNodeIndex(sourceAssetId);
    int targetIdx = findNodeIndex(targetAssetId);

    if (srcIdx == -1 || targetIdx == -1) return result;
    if (srcIdx == targetIdx) {
        result.pathFound = true;
        result.assetSequence.push_back(sourceAssetId);
        result.totalPathCost = 0.0;
        return result;
    }

    const double INF = std::numeric_limits<double>::infinity();
    std::vector<double> dist(m_nodes.size(), INF);
    std::vector<int> parent(m_nodes.size(), -1);
    std::vector<GraphEdge> incomingEdge(m_nodes.size());
    std::vector<bool> processed(m_nodes.size(), false);

    dist[srcIdx] = 0.0;

    for (size_t step = 0; step < m_nodes.size(); ++step) {
        // Find unprocessed node with smallest distance
        int u = -1;
        double minDist = INF;
        for (size_t i = 0; i < m_nodes.size(); ++i) {
            if (!processed[i] && dist[i] < minDist) {
                minDist = dist[i];
                u = static_cast<int>(i);
            }
        }

        if (u == -1 || u == targetIdx) break; // All remaining unreachable or target reached
        processed[u] = true;

        for (const auto& edge : m_nodes[u].edges) {
            int v = findNodeIndex(edge.targetAssetId);
            if (v != -1 && !processed[v]) {
                double newDist = dist[u] + edge.riskWeight;
                if (newDist < dist[v]) {
                    dist[v] = newDist;
                    parent[v] = u;
                    incomingEdge[v] = edge;
                }
            }
        }
    }

    if (dist[targetIdx] == INF) {
        return result; // Target not reachable
    }

    result.pathFound = true;
    result.totalPathCost = dist[targetIdx];

    // Reconstruct path from target to source
    std::vector<std::string> pathNodes;
    std::vector<AttackStep> steps;

    int curr = targetIdx;
    while (curr != srcIdx && curr != -1) {
        pathNodes.push_back(m_nodes[curr].assetId);
        int p = parent[curr];
        if (p != -1) {
            AttackStep step;
            step.fromAssetId = m_nodes[p].assetId;
            step.toAssetId = m_nodes[curr].assetId;
            step.protocol = incomingEdge[curr].protocol;
            step.port = incomingEdge[curr].port;
            step.weight = incomingEdge[curr].riskWeight;
            steps.push_back(step);
        }
        curr = p;
    }
    pathNodes.push_back(m_nodes[srcIdx].assetId);

    std::reverse(pathNodes.begin(), pathNodes.end());
    std::reverse(steps.begin(), steps.end());

    result.assetSequence = pathNodes;
    result.steps = steps;
    return result;
}

// 3. Cycle Detection via DFS (Graph Coloring: 0 = White, 1 = Gray, 2 = Black)
bool CustomDirectedGraph::dfsCycleCheck(int nodeIndex, std::vector<int>& color) const {
    color[nodeIndex] = 1; // Mark as visiting (Gray)

    for (const auto& edge : m_nodes[nodeIndex].edges) {
        int neighborIdx = findNodeIndex(edge.targetAssetId);
        if (neighborIdx != -1) {
            if (color[neighborIdx] == 1) {
                return true; // Cycle detected: back-edge to an active ancestor
            }
            if (color[neighborIdx] == 0 && dfsCycleCheck(neighborIdx, color)) {
                return true;
            }
        }
    }

    color[nodeIndex] = 2; // Mark as completed (Black)
    return false;
}

bool CustomDirectedGraph::detectNetworkCycles() const {
    std::vector<int> color(m_nodes.size(), 0);
    for (size_t i = 0; i < m_nodes.size(); ++i) {
        if (color[i] == 0) {
            if (dfsCycleCheck(static_cast<int>(i), color)) {
                return true;
            }
        }
    }
    return false;
}

} // namespace CyberGuard

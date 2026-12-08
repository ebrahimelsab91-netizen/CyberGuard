#pragma once
#include <string>
#include <vector>
#include "../domain/models/Asset.h"

namespace CyberGuard {

struct GraphEdge {
    std::string targetAssetId;
    std::string protocol;
    int port = 0;
    double riskWeight = 1.0; // Weight representing friction or exploit difficulty (lower = easier path)
};

struct GraphNode {
    std::string assetId;
    std::string assetName;
    AssetCriticality criticality = AssetCriticality::Medium;
    std::vector<GraphEdge> edges;
};

struct AttackStep {
    std::string fromAssetId;
    std::string toAssetId;
    std::string protocol;
    int port = 0;
    double weight = 0.0;
};

struct AttackPathResult {
    bool pathFound = false;
    std::vector<std::string> assetSequence;
    std::vector<AttackStep> steps;
    double totalPathCost = 0.0;
};

/**
 * @brief Custom Directed Graph with Adjacency List representation.
 * Designed for Academic Network Attack Path Analysis and Blast Radius Simulation.
 *
 * Algorithms implemented from scratch:
 *  1. BFS (Breadth-First Search) for Lateral Movement & Blast Radius discovery: O(V + E)
 *  2. Dijkstra's Algorithm for Least-Resistance Critical Attack Path: O((V + E) log V)
 *  3. DFS (Depth-First Search) for Network Cycle and Loop Detection: O(V + E)
 */
class CustomDirectedGraph {
public:
    CustomDirectedGraph();
    ~CustomDirectedGraph() = default;

    // Graph Construction
    bool addNode(const std::string& assetId, const std::string& assetName, AssetCriticality crit = AssetCriticality::Medium);
    bool addEdge(const std::string& fromAssetId, const std::string& toAssetId, const std::string& protocol, int port, double riskWeight = 1.0);
    void clear();

    // Queries
    bool hasNode(const std::string& assetId) const;
    const GraphNode* getNode(const std::string& assetId) const;
    std::vector<std::string> getAllNodeIds() const;
    size_t getNodeCount() const { return m_nodes.size(); }
    size_t getEdgeCount() const;

    // Academic Algorithms
    // 1. Blast Radius via Breadth-First Search (BFS)
    std::vector<std::string> calculateBlastRadius(const std::string& compromisedAssetId) const;

    // 2. Critical Attack Path via Dijkstra's Algorithm
    AttackPathResult findCriticalAttackPath(const std::string& sourceAssetId, const std::string& targetAssetId) const;

    // 3. Cycle Detection via DFS (Graph Coloring: White, Gray, Black)
    bool detectNetworkCycles() const;

private:
    int findNodeIndex(const std::string& assetId) const;
    bool dfsCycleCheck(int nodeIndex, std::vector<int>& color) const;

    std::vector<GraphNode> m_nodes;
};

} // namespace CyberGuard

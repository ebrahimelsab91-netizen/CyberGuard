#pragma once
#include <QString>
#include <QSqlDatabase>
#include <vector>
#include "../domain/models/Vulnerability.h"
#include "../domain/models/Asset.h"
#include "../domain/models/AuditLog.h"

namespace CyberGuard {

struct TopologyEdge {
    std::string fromAsset;
    std::string toAsset;
    std::string protocol;
    int port = 0;
    double weight = 1.0;
};

struct QuarantineEntry {
    int id = 0;
    std::string fileName;
    std::string originalPath;
    std::string quarantinePath;
    std::string sha256;
    std::string detectionName;
    std::string reason;
    std::string quarantinedAt;
};

class DatabaseManager {
public:
    static DatabaseManager& instance();

    bool initDatabase(const QString& dbPath = "cyberguard.db");
    void closeDatabase();

    bool saveVulnerability(const Vulnerability& vuln);
    std::vector<Vulnerability> getAllVulnerabilities();
    bool updateVulnerabilityStatus(const std::string& id, Status newStatus);
    bool deleteVulnerability(const std::string& id);

    bool saveAsset(const Asset& asset);
    std::vector<Asset> getAllAssets();

    // Network Topology (Graph Persistence)
    bool saveTopologyEdge(const TopologyEdge& edge);
    std::vector<TopologyEdge> getAllTopologyEdges();
    void seedSampleTopology();

    // Audit Logging
    bool logAudit(const AuditEntry& entry);
    std::vector<AuditEntry> getAllAuditLogs();

    // Quarantine Vault
    bool saveQuarantineEntry(const QuarantineEntry& entry);
    std::vector<QuarantineEntry> getAllQuarantineEntries();
    bool deleteQuarantineEntry(int id);

    void seedSampleData();

private:
    DatabaseManager() = default;
    ~DatabaseManager();
    DatabaseManager(const DatabaseManager&) = delete;
    DatabaseManager& operator=(const DatabaseManager&) = delete;

    bool createTables();
    QSqlDatabase m_db;
};

} // namespace CyberGuard

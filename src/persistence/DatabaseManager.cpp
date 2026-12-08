#include "DatabaseManager.h"
#include <QSqlQuery>
#include <QSqlError>
#include <QDateTime>
#include <QDebug>

namespace CyberGuard {

DatabaseManager& DatabaseManager::instance() {
    static DatabaseManager instance;
    return instance;
}

DatabaseManager::~DatabaseManager() {
    closeDatabase();
}

bool DatabaseManager::initDatabase(const QString& dbPath) {
    if (QSqlDatabase::contains("qt_sql_default_connection")) {
        m_db = QSqlDatabase::database("qt_sql_default_connection");
    } else {
        m_db = QSqlDatabase::addDatabase("QSQLITE");
    }

    m_db.setDatabaseName(dbPath);

    if (!m_db.open()) {
        qCritical() << "Failed to open SQLite database:" << m_db.lastError().text();
        return false;
    }

    return createTables();
}

void DatabaseManager::closeDatabase() {
    if (m_db.isOpen()) {
        m_db.close();
    }
}

bool DatabaseManager::createTables() {
    QSqlQuery query(m_db);

    // Assets table
    bool success = query.exec(
        "CREATE TABLE IF NOT EXISTS assets ("
        "id TEXT PRIMARY KEY, "
        "name TEXT NOT NULL, "
        "environment TEXT, "
        "criticality INTEGER, "
        "technical_owner TEXT, "
        "ip_hostname TEXT"
        ");"
    );
    if (!success) return false;

    // Vulnerabilities table
    success = query.exec(
        "CREATE TABLE IF NOT EXISTS vulnerabilities ("
        "id TEXT PRIMARY KEY, "
        "title TEXT NOT NULL, "
        "description TEXT, "
        "severity INTEGER, "
        "risk_score REAL, "
        "status INTEGER, "
        "owner TEXT, "
        "asset_id TEXT, "
        "proof TEXT, "
        "discovered_date TEXT, "
        "target_date TEXT, "
        "exposure_score INTEGER, "
        "exploitability_score INTEGER, "
        "sla_days INTEGER, "
        "FOREIGN KEY(asset_id) REFERENCES assets(id)"
        ");"
    );
    if (!success) return false;

    // Remediation table
    success = query.exec(
        "CREATE TABLE IF NOT EXISTS remediation ("
        "vuln_id TEXT PRIMARY KEY, "
        "solution TEXT, "
        "assigned_to TEXT, "
        "target_date TEXT, "
        "is_verified INTEGER, "
        "verification_notes TEXT, "
        "FOREIGN KEY(vuln_id) REFERENCES vulnerabilities(id)"
        ");"
    );
    if (!success) return false;

    // Audit Log table
    success = query.exec(
        "CREATE TABLE IF NOT EXISTS audit_log ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "timestamp TEXT, "
        "performed_by TEXT, "
        "action TEXT, "
        "details TEXT, "
        "reason TEXT"
        ");"
    );
    if (!success) return false;

    // Network Topology table (Directed Graph Edges)
    success = query.exec(
        "CREATE TABLE IF NOT EXISTS network_topology ("
        "from_asset TEXT NOT NULL, "
        "to_asset TEXT NOT NULL, "
        "protocol TEXT, "
        "port INTEGER, "
        "weight REAL, "
        "PRIMARY KEY (from_asset, to_asset, port)"
        ");"
    );
    if (!success) return false;

    // Quarantine Vault table
    success = query.exec(
        "CREATE TABLE IF NOT EXISTS quarantine ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "file_name TEXT NOT NULL, "
        "original_path TEXT NOT NULL, "
        "quarantine_path TEXT NOT NULL, "
        "sha256 TEXT, "
        "detection_name TEXT, "
        "reason TEXT, "
        "quarantined_at TEXT"
        ");"
    );

    return success;
}

bool DatabaseManager::saveVulnerability(const Vulnerability& vuln) {
    QSqlQuery q(m_db);
    q.prepare(
        "INSERT OR REPLACE INTO vulnerabilities "
        "(id, title, description, severity, risk_score, status, owner, asset_id, proof, "
        "discovered_date, target_date, exposure_score, exploitability_score, sla_days) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"
    );
    q.addBindValue(QString::fromStdString(vuln.id));
    q.addBindValue(QString::fromStdString(vuln.title));
    q.addBindValue(QString::fromStdString(vuln.description));
    q.addBindValue(static_cast<int>(vuln.severity));
    q.addBindValue(vuln.riskScore);
    q.addBindValue(static_cast<int>(vuln.status));
    q.addBindValue(QString::fromStdString(vuln.owner));
    q.addBindValue(QString::fromStdString(vuln.affectedAssetId));
    q.addBindValue(QString::fromStdString(vuln.proof));
    q.addBindValue(QString::fromStdString(vuln.discoveredDate));
    q.addBindValue(QString::fromStdString(vuln.targetRemediationDate));
    q.addBindValue(vuln.exposureScore);
    q.addBindValue(vuln.exploitabilityScore);
    q.addBindValue(vuln.slaDaysRemaining);

    return q.exec();
}

std::vector<Vulnerability> DatabaseManager::getAllVulnerabilities() {
    std::vector<Vulnerability> list;
    QSqlQuery q("SELECT id, title, description, severity, risk_score, status, owner, asset_id, proof, "
                "discovered_date, target_date, exposure_score, exploitability_score, sla_days "
                "FROM vulnerabilities ORDER BY risk_score DESC;", m_db);

    while (q.next()) {
        Vulnerability v;
        v.id = q.value(0).toString().toStdString();
        v.title = q.value(1).toString().toStdString();
        v.description = q.value(2).toString().toStdString();
        v.severity = static_cast<Severity>(q.value(3).toInt());
        v.riskScore = q.value(4).toDouble();
        v.status = static_cast<Status>(q.value(5).toInt());
        v.owner = q.value(6).toString().toStdString();
        v.affectedAssetId = q.value(7).toString().toStdString();
        v.proof = q.value(8).toString().toStdString();
        v.discoveredDate = q.value(9).toString().toStdString();
        v.targetRemediationDate = q.value(10).toString().toStdString();
        v.exposureScore = q.value(11).toInt();
        v.exploitabilityScore = q.value(12).toInt();
        v.slaDaysRemaining = q.value(13).toInt();
        list.push_back(v);
    }
    return list;
}

bool DatabaseManager::updateVulnerabilityStatus(const std::string& id, Status newStatus) {
    QSqlQuery q(m_db);
    q.prepare("UPDATE vulnerabilities SET status = ? WHERE id = ?;");
    q.addBindValue(static_cast<int>(newStatus));
    q.addBindValue(QString::fromStdString(id));
    return q.exec();
}

bool DatabaseManager::deleteVulnerability(const std::string& id) {
    QSqlQuery q(m_db);
    q.prepare("DELETE FROM vulnerabilities WHERE id = ?;");
    q.addBindValue(QString::fromStdString(id));
    return q.exec();
}

bool DatabaseManager::saveAsset(const Asset& asset) {
    QSqlQuery q(m_db);
    q.prepare("INSERT OR REPLACE INTO assets (id, name, environment, criticality, technical_owner, ip_hostname) "
              "VALUES (?, ?, ?, ?, ?, ?);");
    q.addBindValue(QString::fromStdString(asset.id));
    q.addBindValue(QString::fromStdString(asset.name));
    q.addBindValue(QString::fromStdString(asset.environment));
    q.addBindValue(static_cast<int>(asset.criticality));
    q.addBindValue(QString::fromStdString(asset.technicalOwner));
    q.addBindValue(QString::fromStdString(asset.ipOrHostname));
    return q.exec();
}

std::vector<Asset> DatabaseManager::getAllAssets() {
    std::vector<Asset> list;
    QSqlQuery q("SELECT id, name, environment, criticality, technical_owner, ip_hostname FROM assets;", m_db);
    while (q.next()) {
        Asset a;
        a.id = q.value(0).toString().toStdString();
        a.name = q.value(1).toString().toStdString();
        a.environment = q.value(2).toString().toStdString();
        a.criticality = static_cast<AssetCriticality>(q.value(3).toInt());
        a.technicalOwner = q.value(4).toString().toStdString();
        a.ipOrHostname = q.value(5).toString().toStdString();
        list.push_back(a);
    }
    return list;
}

bool DatabaseManager::logAudit(const AuditEntry& entry) {
    QSqlQuery q(m_db);
    q.prepare("INSERT INTO audit_log (timestamp, performed_by, action, details, reason) "
              "VALUES (?, ?, ?, ?, ?);");
    QString ts = entry.timestamp.empty() 
        ? QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss")
        : QString::fromStdString(entry.timestamp);
    q.addBindValue(ts);
    q.addBindValue(QString::fromStdString(entry.performedBy.empty() ? "System" : entry.performedBy));
    q.addBindValue(QString::fromStdString(entry.action));
    q.addBindValue(QString::fromStdString(entry.details));
    q.addBindValue(QString::fromStdString(entry.reason));
    return q.exec();
}

std::vector<AuditEntry> DatabaseManager::getAllAuditLogs() {
    std::vector<AuditEntry> list;
    QSqlQuery q("SELECT id, timestamp, performed_by, action, details, reason "
                "FROM audit_log ORDER BY id DESC;", m_db);
    while (q.next()) {
        AuditEntry e;
        e.id = q.value(0).toInt();
        e.timestamp = q.value(1).toString().toStdString();
        e.performedBy = q.value(2).toString().toStdString();
        e.action = q.value(3).toString().toStdString();
        e.details = q.value(4).toString().toStdString();
        e.reason = q.value(5).toString().toStdString();
        list.push_back(e);
    }
    return list;
}

bool DatabaseManager::saveQuarantineEntry(const QuarantineEntry& entry) {
    QSqlQuery q(m_db);
    q.prepare("INSERT INTO quarantine (file_name, original_path, quarantine_path, sha256, detection_name, reason, quarantined_at) "
              "VALUES (?, ?, ?, ?, ?, ?, ?);");
    QString ts = entry.quarantinedAt.empty()
        ? QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss")
        : QString::fromStdString(entry.quarantinedAt);
    q.addBindValue(QString::fromStdString(entry.fileName));
    q.addBindValue(QString::fromStdString(entry.originalPath));
    q.addBindValue(QString::fromStdString(entry.quarantinePath));
    q.addBindValue(QString::fromStdString(entry.sha256));
    q.addBindValue(QString::fromStdString(entry.detectionName));
    q.addBindValue(QString::fromStdString(entry.reason));
    q.addBindValue(ts);
    return q.exec();
}

std::vector<QuarantineEntry> DatabaseManager::getAllQuarantineEntries() {
    std::vector<QuarantineEntry> list;
    QSqlQuery q("SELECT id, file_name, original_path, quarantine_path, sha256, detection_name, reason, quarantined_at "
                "FROM quarantine ORDER BY id DESC;", m_db);
    while (q.next()) {
        QuarantineEntry e;
        e.id = q.value(0).toInt();
        e.fileName = q.value(1).toString().toStdString();
        e.originalPath = q.value(2).toString().toStdString();
        e.quarantinePath = q.value(3).toString().toStdString();
        e.sha256 = q.value(4).toString().toStdString();
        e.detectionName = q.value(5).toString().toStdString();
        e.reason = q.value(6).toString().toStdString();
        e.quarantinedAt = q.value(7).toString().toStdString();
        list.push_back(e);
    }
    return list;
}

bool DatabaseManager::deleteQuarantineEntry(int id) {
    QSqlQuery q(m_db);
    q.prepare("DELETE FROM quarantine WHERE id = ?;");
    q.addBindValue(id);
    return q.exec();
}

bool DatabaseManager::saveTopologyEdge(const TopologyEdge& edge) {
    QSqlQuery q(m_db);
    q.prepare("INSERT OR REPLACE INTO network_topology (from_asset, to_asset, protocol, port, weight) "
              "VALUES (?, ?, ?, ?, ?);");
    q.addBindValue(QString::fromStdString(edge.fromAsset));
    q.addBindValue(QString::fromStdString(edge.toAsset));
    q.addBindValue(QString::fromStdString(edge.protocol));
    q.addBindValue(edge.port);
    q.addBindValue(edge.weight);
    return q.exec();
}

std::vector<TopologyEdge> DatabaseManager::getAllTopologyEdges() {
    std::vector<TopologyEdge> edges;
    QSqlQuery q("SELECT from_asset, to_asset, protocol, port, weight FROM network_topology;", m_db);
    while (q.next()) {
        TopologyEdge e;
        e.fromAsset = q.value(0).toString().toStdString();
        e.toAsset = q.value(1).toString().toStdString();
        e.protocol = q.value(2).toString().toStdString();
        e.port = q.value(3).toInt();
        e.weight = q.value(4).toDouble();
        edges.push_back(e);
    }
    return edges;
}

void DatabaseManager::seedSampleTopology() {
    QSqlQuery check("SELECT COUNT(*) FROM network_topology;", m_db);
    if (check.next() && check.value(0).toInt() > 0) {
        return; // Already seeded
    }

    // Additional Enterprise Assets
    Asset srv3{"ASSET-003", "API Microservices Gateway", "Production", AssetCriticality::High, "DevOps Lead", "10.0.1.20"};
    Asset srv4{"ASSET-004", "Core Relational Database Cluster", "Production", AssetCriticality::MissionCritical, "DBA Admin", "10.0.2.10"};
    Asset srv5{"ASSET-005", "Management Bastion Host", "Internal", AssetCriticality::Medium, "SecOps Ops", "172.16.0.5"};
    saveAsset(srv3);
    saveAsset(srv4);
    saveAsset(srv5);

    // Realistic Network Connections & Attack Vectors
    // Web Portal -> API Gateway
    saveTopologyEdge({"ASSET-002", "ASSET-003", "HTTPS/REST", 8443, 1.2});
    // API Gateway -> Core Database Cluster (Short resistance path)
    saveTopologyEdge({"ASSET-003", "ASSET-004", "PostgreSQL", 5432, 1.5});
    // API Gateway -> Core Payment Gateway
    saveTopologyEdge({"ASSET-003", "ASSET-001", "mTLS/gRPC", 9090, 2.0});
    // Bastion Host -> Core Payment Gateway (Privileged admin access)
    saveTopologyEdge({"ASSET-005", "ASSET-001", "SSH", 22, 2.5});
    // Bastion Host -> Core Database Cluster (Direct maintenance access)
    saveTopologyEdge({"ASSET-005", "ASSET-004", "SSH", 22, 3.0});
    // Payment Gateway -> Core Database Cluster (Transaction log sync)
    saveTopologyEdge({"ASSET-001", "ASSET-004", "Internal Sync", 7000, 1.0});
}

void DatabaseManager::seedSampleData() {
    QSqlQuery check("SELECT COUNT(*) FROM vulnerabilities;", m_db);
    if (check.next() && check.value(0).toInt() > 0) {
        return; // Already seeded
    }

    Asset srv1{"ASSET-001", "Core Payment Gateway", "Production", AssetCriticality::MissionCritical, "Ahmed SecOps", "10.0.1.50"};
    Asset srv2{"ASSET-002", "Customer Web Portal", "Production", AssetCriticality::High, "Sara Dev", "192.168.10.12"};
    saveAsset(srv1);
    saveAsset(srv2);

    Vulnerability v1;
    v1.id = "VULN-1001";
    v1.title = "Remote Code Execution via Log4j";
    v1.description = "Critical JNDI injection flaw in authentication service.";
    v1.severity = Severity::Critical;
    v1.exposureScore = 5;
    v1.exploitabilityScore = 5;
    v1.slaDaysRemaining = 1;
    v1.riskScore = v1.calculatePriority();
    v1.status = Status::InProgress;
    v1.owner = "SecOps Lead";
    v1.affectedAssetId = srv1.id;
    v1.proof = "CVE-2021-44228 payload PoC verified.";
    v1.discoveredDate = "2026-11-15";
    v1.targetRemediationDate = "2026-11-22";

    Vulnerability v2;
    v2.id = "VULN-1002";
    v2.title = "SQL Injection in User Login Endpoint";
    v2.description = "Bypass authentication using crafted SQL query.";
    v2.severity = Severity::High;
    v2.exposureScore = 4;
    v2.exploitabilityScore = 4;
    v2.slaDaysRemaining = 5;
    v2.riskScore = v2.calculatePriority();
    v2.status = Status::New;
    v2.owner = "Sara Dev";
    v2.affectedAssetId = srv2.id;
    v2.proof = "POST /api/login ' OR 1=1-- returns 200 OK";
    v2.discoveredDate = "2026-11-18";
    v2.targetRemediationDate = "2026-11-25";

    Vulnerability v3;
    v3.id = "VULN-1003";
    v3.title = "Weak TLS 1.0/1.1 Cipher Suites Enabled";
    v3.description = "Legacy encryption protocols supported on edge load balancer.";
    v3.severity = Severity::Medium;
    v3.exposureScore = 3;
    v3.exploitabilityScore = 2;
    v3.slaDaysRemaining = 18;
    v3.riskScore = v3.calculatePriority();
    v3.status = Status::Fixed;
    v3.owner = "Network Admin";
    v3.affectedAssetId = srv1.id;
    v3.proof = "SSLScan detected TLSv1.0 support.";
    v3.discoveredDate = "2026-11-01";
    v3.targetRemediationDate = "2026-12-01";

    saveVulnerability(v1);
    saveVulnerability(v2);
    saveVulnerability(v3);

    seedSampleTopology();
}

} // namespace CyberGuard

#pragma once
#include <string>

namespace CyberGuard {

struct AuditEntry {
    int id = 0;
    std::string timestamp;
    std::string performedBy;
    std::string action;       // e.g. "STATUS_CHANGE", "SEVERITY_UPDATE"
    std::string details;
    std::string reason;
};

} // namespace CyberGuard

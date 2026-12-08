#pragma once
#include <string>

namespace CyberGuard {

struct RemediationPlan {
    std::string vulnId;
    std::string solutionDescription;
    std::string assignedTo;
    std::string targetDate;
    bool isVerified = false;
    std::string verificationNotes;
};

} // namespace CyberGuard

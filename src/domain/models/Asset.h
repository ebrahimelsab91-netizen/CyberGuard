#pragma once
#include <string>

namespace CyberGuard {

enum class AssetCriticality {
    Low,
    Medium,
    High,
    MissionCritical
};

struct Asset {
    std::string id;            // ASSET-XXXX
    std::string name;          // e.g. "Primary Payment Gateway"
    std::string environment;   // e.g. "Production", "Staging", "Internal"
    AssetCriticality criticality = AssetCriticality::Medium;
    std::string technicalOwner;
    std::string ipOrHostname;
};

} // namespace CyberGuard

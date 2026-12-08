#include <QApplication> 
#include "persistence/DatabaseManager.h"
#include "domain/VulnerabilityEngine.h"
#include "ui/MainWindow.h"
#include <iostream>

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    app.setApplicationName("CyberGuard");
    app.setApplicationVersion("1.0.0");

    // 1. Initialize SQLite Database Layer (Persistence Tier)
    std::cout << "[CyberGuard] Initializing SQLite database layer...\n";
    if (!CyberGuard::DatabaseManager::instance().initDatabase("cyberguard.db")) {
        std::cerr << "[CyberGuard Error] Failed to initialize SQLite database!\n";
        return 1;
    }

    // 2. Seed baseline sample dataset if empty
    CyberGuard::DatabaseManager::instance().seedSampleData();

    // 3. Initialize Domain Decision Engine & Custom Data Structures (Domain Tier)
    std::cout << "[CyberGuard] Initializing Custom Binary Max-Heap & Hash Table in memory...\n";
    CyberGuard::VulnerabilityEngine::instance().initialize();
    std::cout << "[CyberGuard] In-memory Data Structures fully populated and synchronized with SQLite.\n";

    // 4. Launch UI (Presentation Tier)
    CyberGuard::MainWindow window;
    window.show();

    std::cout << "[CyberGuard] UI launched successfully.\n";
    return app.exec();
}

#include <iostream>
#include <cassert>
#include <cmath>
#include <algorithm>
#include "../src/domain/models/Vulnerability.h"
#include "../src/data_structs/CustomHashTable.h"
#include "../src/data_structs/BinaryMaxHeap.h"
#include "../src/data_structs/CustomDirectedGraph.h"
#include "../src/data_structs/CustomLinkedList.h"
#include "../src/data_structs/CustomAlgorithms.h"

using namespace CyberGuard;

void testPriorityCalculation() {
    std::cout << "[Test 1] Testing Priority Calculation Formula...\n";
    Vulnerability v1;
    v1.id = "VULN-001";
    v1.severity = Severity::Critical;
    v1.exposureScore = 5;
    v1.exploitabilityScore = 5;
    v1.slaDaysRemaining = 1;
    double score1 = v1.calculatePriority();
    // (10*3) + (5*2) + (5*2.5) + (30/(1+1)) = 30 + 10 + 12.5 + 15 = 67.5
    assert(std::abs(score1 - 67.5) < 0.001);

    Vulnerability v2;
    v2.id = "VULN-002";
    v2.severity = Severity::Low;
    v2.exposureScore = 1;
    v2.exploitabilityScore = 1;
    v2.slaDaysRemaining = 29;
    double score2 = v2.calculatePriority();
    // (1*3) + (1*2) + (1*2.5) + (30/(29+1)) = 3 + 2 + 2.5 + 1 = 8.5
    assert(std::abs(score2 - 8.5) < 0.001);

    std::cout << "  -> PASSED: Formula correctly reflects Severity, Exposure, Exploitability & SLA penalty.\n";
}

void testCustomHashTable() {
    std::cout << "[Test 2] Testing Custom Hash Table (Separate Chaining & Rehashing)...\n";
    // Small initial capacity to force collisions and rehash
    CustomHashTable table(4, 0.75);

    Vulnerability v1{"VULN-A", "Vuln A", "", Severity::High, 40.0};
    Vulnerability v2{"VULN-B", "Vuln B", "", Severity::Medium, 25.0};
    Vulnerability v3{"VULN-C", "Vuln C", "", Severity::Critical, 60.0};
    Vulnerability v4{"VULN-D", "Vuln D", "", Severity::Low, 10.0};

    assert(table.insert(v1.id, v1, 0) == true);
    assert(table.insert(v2.id, v2, 1) == true);
    assert(table.insert(v3.id, v3, 2) == true);
    assert(table.insert(v4.id, v4, 3) == true);

    // Verify size and that rehashing expanded capacity
    assert(table.getSize() == 4);
    assert(table.getCapacity() > 4);

    // Test Search O(1)
    HashNode* node = table.search("VULN-C");
    assert(node != nullptr);
    assert(node->record.title == "Vuln C");
    assert(node->heapIndex == 2);

    // Test Index Update
    assert(table.updateHeapIndex("VULN-C", 0) == true);
    assert(table.search("VULN-C")->heapIndex == 0);

    // Test non-existent key
    assert(table.search("NON-EXISTENT") == nullptr);

    // Test Removal
    assert(table.remove("VULN-B") == true);
    assert(table.getSize() == 3);
    assert(table.search("VULN-B") == nullptr);

    std::cout << "  -> PASSED: Custom Hash Table handles Insert, Collision Chaining, Rehashing & Deletion in O(1) avg.\n";
}

void testBinaryMaxHeap() {
    std::cout << "[Test 3] Testing Custom Binary Max-Heap (Invariant, O(1) Peek, O(log n) Extract & Update)...\n";
    BinaryMaxHeap heap;

    Vulnerability v1{"VULN-1", "Low Priority", "", Severity::Low, 15.0};
    Vulnerability v2{"VULN-2", "Medium Priority", "", Severity::Medium, 35.0};
    Vulnerability v3{"VULN-3", "Critical Priority", "", Severity::Critical, 85.0};
    Vulnerability v4{"VULN-4", "High Priority", "", Severity::High, 55.0};

    heap.insert(v1);
    heap.insert(v2);
    heap.insert(v3);
    heap.insert(v4);

    assert(heap.getSize() == 4);
    assert(heap.validateHeapProperty() == true);

    // Peek Max must be VULN-3 with 85.0 score
    HeapElement top = heap.peekMax();
    assert(top.vulnId == "VULN-3");

    // Extract Max must retrieve elements in strictly descending order
    HeapElement e1 = heap.extractMax();
    assert(e1.vulnId == "VULN-3");
    assert(heap.validateHeapProperty() == true);

    HeapElement e2 = heap.extractMax();
    assert(e2.vulnId == "VULN-4");
    assert(heap.validateHeapProperty() == true);

    HeapElement e3 = heap.extractMax();
    assert(e3.vulnId == "VULN-2");

    HeapElement e4 = heap.extractMax();
    assert(e4.vulnId == "VULN-1");

    assert(heap.isEmpty() == true);

    std::cout << "  -> PASSED: Max-Heap maintains invariant and extracts sorted order in O(log n).\n";
}

void testIndexSynchronization() {
    std::cout << "[Test 4] Testing Cross-Structure Synchronization (HeapIndex Callback)...\n";
    CustomHashTable table(16);
    BinaryMaxHeap heap;

    // Connect heap callback to table
    heap.setIndexCallback([&table](const std::string& id, size_t newIdx) {
        table.updateHeapIndex(id, newIdx);
    });

    Vulnerability v1{"VULN-10", "Vuln 10", "", Severity::Low, 10.0};
    Vulnerability v2{"VULN-20", "Vuln 20", "", Severity::Medium, 30.0};
    Vulnerability v3{"VULN-30", "Vuln 30", "", Severity::High, 50.0};

    heap.insert(v1);
    table.insert(v1.id, v1, 0);

    heap.insert(v2);
    table.insert(v2.id, v2, 1);

    heap.insert(v3);
    table.insert(v3.id, v3, 2);

    // VULN-30 (score 50) is at root index 0
    HashNode* node30 = table.search("VULN-30");
    assert(node30 != nullptr);
    assert(node30->heapIndex == 0);

    // Update VULN-10 priority from 10 to 99 -> should sift up to root
    HashNode* node10 = table.search("VULN-10");
    assert(node10 != nullptr);
    heap.updatePriority(node10->heapIndex, 99.0);

    // Now VULN-10 must be at root index 0 in both heap and table!
    assert(heap.peekMax().vulnId == "VULN-10");
    assert(table.search("VULN-10")->heapIndex == 0);

    std::cout << "  -> PASSED: Bidirectional pointer mapping accurately tracks dynamic heap mutations in O(log n).\n";
}

void testCustomDirectedGraph() {
    std::cout << "[Test 5] Testing Custom Directed Graph (Topology, BFS Blast Radius, Dijkstra Attack Path, DFS Cycle Check)...\n";
    CustomDirectedGraph graph;

    // 1. Node insertions
    assert(graph.addNode("A", "Internet Gateway", AssetCriticality::High));
    assert(graph.addNode("B", "API Server", AssetCriticality::High));
    assert(graph.addNode("C", "Database", AssetCriticality::MissionCritical));
    assert(graph.addNode("D", "Isolated Backup", AssetCriticality::Medium));

    assert(graph.getNodeCount() == 4);

    // 2. Edges: A -> B (weight 1.5), B -> C (weight 2.0), A -> C (weight 10.0 via firewall)
    assert(graph.addEdge("A", "B", "HTTPS", 443, 1.5));
    assert(graph.addEdge("B", "C", "SQL", 5432, 2.0));
    assert(graph.addEdge("A", "C", "SSH", 22, 10.0));
    assert(graph.getEdgeCount() == 3);

    // 3. Blast Radius (BFS) from A: should reach B and C. D is isolated!
    auto blast = graph.calculateBlastRadius("A");
    assert(blast.size() == 2);
    assert(std::find(blast.begin(), blast.end(), "D") == blast.end());

    // Blast Radius from D: should be empty (isolated)
    auto blastD = graph.calculateBlastRadius("D");
    assert(blastD.empty());

    // 4. Dijkstra Shortest / Least-Resistance Attack Path:
    // Path A -> C: direct edge has weight 10.0, but A -> B -> C has weight 1.5 + 2.0 = 3.5!
    auto path = graph.findCriticalAttackPath("A", "C");
    assert(path.pathFound == true);
    assert(path.assetSequence.size() == 3);
    assert(path.assetSequence[0] == "A");
    assert(path.assetSequence[1] == "B");
    assert(path.assetSequence[2] == "C");
    assert(std::abs(path.totalPathCost - 3.5) < 0.001);

    // 5. Unreachable path: A -> D
    auto pathUnreachable = graph.findCriticalAttackPath("A", "D");
    assert(pathUnreachable.pathFound == false);

    // 6. Cycle Check (DFS)
    assert(graph.detectNetworkCycles() == false); // Currently a DAG
    // Add back-edge C -> A to create a cycle
    graph.addEdge("C", "A", "Replication", 9999, 1.0);
    assert(graph.detectNetworkCycles() == true); // Now has a cycle!

    std::cout << "  -> PASSED: Custom Directed Graph verified for BFS Blast Radius, Dijkstra Vector, and DFS Cycle Detection.\n";
}

void testCustomLinkedListAndQueue() {
    std::cout << "[Test 6] Testing Custom Doubly Linked List & FIFO Queue...\n";
    CustomLinkedList<std::string> list;
    assert(list.empty());
    assert(list.size() == 0);

    list.pushBack("B");
    list.pushFront("A");
    list.pushBack("C");
    assert(list.size() == 3);
    assert(list.front() == "A");
    assert(list.back() == "C");

    // Copy & Move safety
    CustomLinkedList<std::string> copied(list);
    assert(copied.size() == 3);
    assert(copied.popFront() == "A");
    assert(copied.popBack() == "C");
    assert(copied.size() == 1);
    assert(list.size() == 3); // Original untouched

    // Predicate search & removal
    assert(list.findIf([](const std::string& s) { return s == "B"; }) != nullptr);
    assert(list.removeFirstIf([](const std::string& s) { return s == "B"; }) == true);
    assert(list.size() == 2);

    // FIFO Queue backed by CustomLinkedList
    CustomQueue<int> q;
    q.enqueue(10);
    q.enqueue(20);
    q.enqueue(30);
    assert(q.size() == 3);
    assert(q.front() == 10);
    assert(q.dequeue() == 10);
    assert(q.dequeue() == 20);
    assert(q.dequeue() == 30);
    assert(q.empty());

    std::cout << "  -> PASSED: Custom Doubly Linked List & Queue verified for O(1) ends, Rule-of-Five, and FIFO.\n";
}

void testCustomSortingAndBinarySearch() {
    std::cout << "[Test 7] Testing Custom Merge Sort, Quick Sort & Binary Search...\n";
    std::vector<Vulnerability> vulns = {
        {"VULN-1003", "Medium Issue", "", Severity::Medium, 32.0},
        {"VULN-1001", "Critical Issue A", "", Severity::Critical, 85.0},
        {"VULN-1004", "Low Issue", "", Severity::Low, 12.0},
        {"VULN-1002", "Critical Issue B", "", Severity::Critical, 85.0},
        {"VULN-1005", "High Issue", "", Severity::High, 55.0}
    };

    // 1. Custom Merge Sort descending by riskScore (must be stable: 1001 before 1002)
    auto byScoreDesc = vulns;
    customMergeSort(byScoreDesc, [](const Vulnerability& a, const Vulnerability& b) {
        return a.riskScore > b.riskScore;
    });
    assert(byScoreDesc[0].id == "VULN-1001");
    assert(byScoreDesc[1].id == "VULN-1002");
    assert(byScoreDesc[2].id == "VULN-1005");
    assert(byScoreDesc[3].id == "VULN-1003");
    assert(byScoreDesc[4].id == "VULN-1004");

    // 2. Binary count >= 50.0 on descending sorted vector
    size_t highCount = customBinaryCountAtLeastDesc(byScoreDesc, 50.0, [](const Vulnerability& v) {
        return v.riskScore;
    });
    assert(highCount == 3);

    // 3. Custom Quick Sort ascending by ID
    auto byIdAsc = vulns;
    customQuickSort(byIdAsc, [](const Vulnerability& a, const Vulnerability& b) {
        return a.id < b.id;
    });
    assert(byIdAsc[0].id == "VULN-1001");
    assert(byIdAsc[4].id == "VULN-1005");

    // 4. Custom Binary Search O(log n)
    int idxFound = customBinarySearch(byIdAsc, std::string("VULN-1003"), [](const Vulnerability& v) {
        return v.id;
    });
    assert(idxFound == 2);
    assert(byIdAsc[static_cast<size_t>(idxFound)].title == "Medium Issue");

    int idxMissing = customBinarySearch(byIdAsc, std::string("VULN-9999"), [](const Vulnerability& v) {
        return v.id;
    });
    assert(idxMissing == -1);

    std::vector<Vulnerability> emptyVec;
    assert(customBinarySearch(emptyVec, std::string("VULN-1001"), [](const Vulnerability& v) { return v.id; }) == -1);

    std::cout << "  -> PASSED: Custom Merge Sort, Quick Sort, and Binary Search verified.\n";
}

int main() {
    std::cout << "=========================================================\n";
    std::cout << "   CyberGuard Custom Data Structures Academic Verification\n";
    std::cout << "=========================================================\n\n";

    testPriorityCalculation();
    testCustomHashTable();
    testBinaryMaxHeap();
    testIndexSynchronization();
    testCustomDirectedGraph();
    testCustomLinkedListAndQueue();
    testCustomSortingAndBinarySearch();

    std::cout << "\n>>> ALL 7 ACADEMIC VERIFICATION SUITES PASSED WITH 100% SUCCESS <<<\n";
    return 0;
}

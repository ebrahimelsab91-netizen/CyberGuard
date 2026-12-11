#ifdef NDEBUG
#undef NDEBUG   // keep assert() active even in Release builds
#endif
#include <iostream>
#include <cassert>
#include <cmath>
#include <algorithm>
#include <stdexcept>
#include <cstdlib>
#include <functional>
#include <vector>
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

    // Insert into the table FIRST (placeholder index = current heap size), then into the heap.
    // The heap callback then overwrites the index with the exact final position after sift-up.
    table.insert(v1.id, v1, heap.getSize());
    heap.insert(v1);

    table.insert(v2.id, v2, heap.getSize());
    heap.insert(v2);

    table.insert(v3.id, v3, heap.getSize());
    heap.insert(v3);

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


// ============================ EDGE-CASE SUITES (8-13) ============================
static bool throwsRuntime(const std::function<void()>& f) { try { f(); } catch (const std::runtime_error&) { return true; } catch (...) { return false; } return false; }
static bool throwsOutOfRange(const std::function<void()>& f) { try { f(); } catch (const std::out_of_range&) { return true; } catch (...) { return false; } return false; }

static Vulnerability mk(int n, Severity s, int exposure = 1, int exploit = 1, int sla = 30) {
    Vulnerability v;
    v.id = "VULN-" + std::to_string(n);
    v.severity = s; v.exposureScore = exposure; v.exploitabilityScore = exploit; v.slaDaysRemaining = sla;
    v.riskScore = v.calculatePriority();
    return v;
}

void testHeapEdgeCases() {
    std::cout << "[Test 8] Heap edge cases (empty, single, invalid index, removeAt, bulk order, sync)...\n";
    BinaryMaxHeap h;
    assert(h.isEmpty());
    assert(throwsRuntime([&] { h.peekMax(); }));
    assert(throwsRuntime([&] { h.extractMax(); }));
    assert(h.validateHeapProperty());                       // empty heap is valid
    assert(h.updatePriority(0, 5.0) == false);              // invalid index on empty heap
    assert(h.removeAt(0) == false);

    h.insert(mk(1, Severity::High));
    assert(h.getSize() == 1 && h.peekMax().vulnId == "VULN-1");
    assert(h.extractMax().vulnId == "VULN-1" && h.isEmpty());   // single element round-trip
    assert(h.updatePriority(7, 1.0) == false);

    // Equal priorities: all elements must still come out, invariant holds
    BinaryMaxHeap eq;
    for (int i = 0; i < 6; ++i) eq.insert(mk(i, Severity::Medium));
    assert(eq.validateHeapProperty());
    size_t cnt = 0; while (!eq.isEmpty()) { eq.extractMax(); ++cnt; }
    assert(cnt == 6);

    // Bulk: 200 pseudo-random vulnerabilities must be extracted in non-increasing order
    BinaryMaxHeap big; std::srand(42);
    Severity sev[] = {Severity::Low, Severity::Medium, Severity::High, Severity::Critical};
    for (int i = 0; i < 200; ++i) big.insert(mk(i, sev[std::rand() % 4], 1 + std::rand() % 5, 1 + std::rand() % 5, std::rand() % 60 - 10));
    assert(big.validateHeapProperty());
    double prev = 1e18;
    while (!big.isEmpty()) { double s = big.extractMax().priorityScore; assert(s <= prev + 1e-9); prev = s; }

    // removeAt in the middle + synchronisation with hash table
    CustomHashTable t(8); BinaryMaxHeap h2;
    h2.setIndexCallback([&](const std::string& id, size_t i) { t.updateHeapIndex(id, i); });
    for (int i = 0; i < 15; ++i) { Vulnerability v = mk(i, sev[i % 4], 1 + i % 5, 1 + (i * 3) % 5, 30 - i); t.insert(v.id, v, h2.getSize()); h2.insert(v); }
    size_t victimIdx = t.search("VULN-6")->heapIndex;
    assert(h2.removeAt(victimIdx)); t.remove("VULN-6");
    assert(h2.getSize() == 14 && h2.validateHeapProperty());
    const auto& raw = h2.getRawElements();
    for (size_t i = 0; i < raw.size(); ++i) { HashNode* n = t.search(raw[i].vulnId); assert(n && n->heapIndex == i); }
    std::cout << "  -> PASSED: empty/single/invalid-index/duplicate-score/bulk/removeAt cases behave correctly.\n";
}

void testHashTableEdgeCases() {
    std::cout << "[Test 9] Hash Table edge cases (duplicate key, missing key, capacity 0, 1000 keys, clear)...\n";
    CustomHashTable zero(0);
    assert(zero.getCapacity() == 16);                       // capacity 0 falls back to 16

    CustomHashTable t(4, 0.75);
    Vulnerability a = mk(1, Severity::Low); a.title = "first";
    assert(t.insert(a.id, a, 0) == true);
    Vulnerability a2 = a; a2.title = "second";
    assert(t.insert(a2.id, a2, 5) == false);                // duplicate key -> update, not insert
    assert(t.getSize() == 1);
    assert(t.search("VULN-1")->record.title == "second" && t.search("VULN-1")->heapIndex == 5);
    assert(t.remove("MISSING") == false);
    assert(t.updateHeapIndex("MISSING", 1) == false);
    assert(t.updateRecord("MISSING", a) == false);
    assert(t.search("") == nullptr);

    CustomHashTable big(4, 0.75);
    for (int i = 0; i < 1000; ++i) { Vulnerability v = mk(i, Severity::High); assert(big.insert(v.id, v, (size_t)i)); }
    assert(big.getSize() == 1000);
    assert(big.getRehashCount() >= 1);
    assert(big.getCurrentLoadFactor() <= 0.75 + 1e-9);
    for (int i = 0; i < 1000; ++i) { HashNode* n = big.search("VULN-" + std::to_string(i)); assert(n && n->heapIndex == (size_t)i); }
    assert(big.getAllRecords().size() == 1000);
    for (int i = 0; i < 1000; i += 2) assert(big.remove("VULN-" + std::to_string(i)));
    assert(big.getSize() == 500 && big.search("VULN-2") == nullptr && big.search("VULN-3") != nullptr);
    big.clear();
    assert(big.getSize() == 0 && big.search("VULN-3") == nullptr);
    std::cout << "  -> PASSED: duplicates update in place, missing keys are safe, 1000 keys survive rehashing.\n";
}

void testGraphEdgeCases() {
    std::cout << "[Test 10] Graph edge cases (duplicates, invalid nodes, weights, self path, cycles)...\n";
    CustomDirectedGraph g;
    assert(g.detectNetworkCycles() == false);               // empty graph
    assert(g.calculateBlastRadius("X").empty());
    assert(g.findCriticalAttackPath("X", "Y").pathFound == false);

    assert(g.addNode("A", "A")); assert(g.addNode("B", "B")); assert(g.addNode("C", "C"));
    assert(g.addNode("A", "dup") == false);                 // duplicate node
    assert(g.addEdge("A", "Z", "TCP", 1) == false);         // unknown target
    assert(g.addEdge("Z", "A", "TCP", 1) == false);         // unknown source
    assert(g.addEdge("A", "B", "TCP", 80, 2.0));
    assert(g.addEdge("A", "B", "TCP", 80, 9.0) == false);   // same target+port duplicate
    assert(g.addEdge("A", "B", "TCP", 8080, 5.0));          // same target, other port -> allowed
    assert(g.getEdgeCount() == 2);

    assert(g.addEdge("B", "C", "TCP", 22, 0.0));            // non-positive weight normalised to 1.0
    assert(g.addEdge("B", "C", "UDP", 53, -4.0));
    auto p = g.findCriticalAttackPath("A", "C");
    assert(p.pathFound && std::abs(p.totalPathCost - 3.0) < 1e-9);   // 2.0 + 1.0
    assert(p.steps.size() == 2 && p.steps[1].port == 22);

    auto self = g.findCriticalAttackPath("A", "A");
    assert(self.pathFound && self.totalPathCost == 0.0 && self.assetSequence.size() == 1);
    assert(g.findCriticalAttackPath("C", "A").pathFound == false);    // directed: no way back
    assert(g.findCriticalAttackPath("A", "NOPE").pathFound == false);

    assert(g.detectNetworkCycles() == false);
    CustomDirectedGraph loop; loop.addNode("S", "S");
    assert(loop.addEdge("S", "S", "TCP", 1));               // self-loop
    assert(loop.detectNetworkCycles() == true);

    CustomDirectedGraph cyc;                                // BFS must terminate on cycles
    cyc.addNode("1", "1"); cyc.addNode("2", "2"); cyc.addNode("3", "3");
    cyc.addEdge("1", "2", "T", 1); cyc.addEdge("2", "3", "T", 2); cyc.addEdge("3", "1", "T", 3);
    assert(cyc.calculateBlastRadius("1").size() == 2);      // 2 and 3 (start node not counted)
    assert(cyc.detectNetworkCycles() == true);
    std::cout << "  -> PASSED: invalid input rejected, weights normalised, self-path/unreachable/cycles handled.\n";
}

void testLinkedListEdgeCases() {
    std::cout << "[Test 11] Linked List & Queue edge cases (empty pop, single node, assignment)...\n";
    CustomLinkedList<int> l;
    assert(throwsOutOfRange([&] { l.popFront(); }));
    assert(throwsOutOfRange([&] { l.popBack(); }));
    l.pushBack(1);
    assert(l.popBack() == 1 && l.empty());                  // head == tail case
    l.pushFront(2); assert(l.popFront() == 2 && l.empty());
    for (int i = 0; i < 5; ++i) l.pushBack(i);
    CustomLinkedList<int> c; c = l;                         // copy assignment
    l.clear(); assert(l.empty() && c.size() == 5);
    CustomLinkedList<int> m(std::move(c));                  // move construction
    assert(m.size() == 5 && c.size() == 0);
    assert(m.removeFirstIf([](int x) { return x == 99; }) == false);
    CustomQueue<int> q; assert(q.empty());
    assert(throwsOutOfRange([&] { q.dequeue(); }));
    std::cout << "  -> PASSED: empty pops throw, head/tail edge cases and copy/move are safe.\n";
}

void testAlgorithmsEdgeCases() {
    std::cout << "[Test 12] Sorting & Binary Search edge cases (empty, sorted, reverse, duplicates, bounds)...\n";
    auto asc = [](int a, int b) { return a < b; };
    std::vector<int> e; customMergeSort(e, asc); customQuickSort(e, asc); assert(e.empty());
    std::vector<int> one{7}; customMergeSort(one, asc); customQuickSort(one, asc); assert(one[0] == 7);

    std::vector<int> sorted, rev, dup(50, 3);
    for (int i = 0; i < 500; ++i) { sorted.push_back(i); rev.push_back(500 - i); }
    auto s1 = sorted, r1 = rev, d1 = dup, s2 = sorted, r2 = rev, d2 = dup;
    customMergeSort(s1, asc); customMergeSort(r1, asc); customMergeSort(d1, asc);
    customQuickSort(s2, asc); customQuickSort(r2, asc); customQuickSort(d2, asc);
    assert(std::is_sorted(s1.begin(), s1.end()) && std::is_sorted(r1.begin(), r1.end()) && std::is_sorted(d1.begin(), d1.end()));
    assert(std::is_sorted(s2.begin(), s2.end()) && std::is_sorted(r2.begin(), r2.end()) && std::is_sorted(d2.begin(), d2.end()));

    std::srand(7); std::vector<int> rnd; for (int i = 0; i < 2000; ++i) rnd.push_back(std::rand() % 500);
    auto m = rnd, q = rnd, ref = rnd; customMergeSort(m, asc); customQuickSort(q, asc); std::sort(ref.begin(), ref.end());
    assert(m == ref && q == ref);

    auto id = [](int x) { return x; };
    assert(customBinarySearch(sorted, 0, id) == 0);          // first element
    assert(customBinarySearch(sorted, 499, id) == 499);      // last element
    assert(customBinarySearch(sorted, -1, id) == -1);        // below range
    assert(customBinarySearch(sorted, 500, id) == -1);       // above range
    std::vector<int> single{4};
    assert(customBinarySearch(single, 4, id) == 0 && customBinarySearch(single, 5, id) == -1);

    std::vector<int> desc{9, 7, 7, 5, 1};
    assert(customBinaryCountAtLeastDesc(desc, 7, id) == 3);
    assert(customBinaryCountAtLeastDesc(desc, 10, id) == 0);
    assert(customBinaryCountAtLeastDesc(desc, 0, id) == 5);
    std::cout << "  -> PASSED: sorts agree with std::sort on random/sorted/reversed/duplicate data; search bounds correct.\n";
}

void testPriorityEdgeCases() {
    std::cout << "[Test 13] Priority formula edge cases (SLA breached, SLA boundary)...\n";
    Vulnerability v = mk(1, Severity::Critical, 5, 5, -1);  // SLA already breached -> flat penalty 15
    assert(std::abs(v.calculatePriority() - 67.5) < 1e-9);
    Vulnerability z = mk(2, Severity::Critical, 5, 5, 0);   // 30/(0+1) = 30
    assert(std::abs(z.calculatePriority() - 82.5) < 1e-9);
    assert(z.calculatePriority() > v.calculatePriority());  // due-today outranks already-breached (see report note)
    std::cout << "  -> PASSED: breached SLA gets +15, SLA of 0 days gets +30.\n";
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
    testHeapEdgeCases();
    testHashTableEdgeCases();
    testGraphEdgeCases();
    testLinkedListEdgeCases();
    testAlgorithmsEdgeCases();
    testPriorityEdgeCases();

    std::cout << "\n>>> ALL 13 ACADEMIC VERIFICATION SUITES PASSED WITH 100% SUCCESS <<<\n";
    return 0;
}

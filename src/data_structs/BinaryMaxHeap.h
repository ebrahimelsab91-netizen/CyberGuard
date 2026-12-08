#pragma once
#include <vector>
#include <string>
#include <functional>
#include <stdexcept>
#include "../domain/models/Vulnerability.h"

namespace CyberGuard {

/**
 * @brief Heap Element containing key reference and calculated priority score.
 */
struct HeapElement {
    std::string vulnId;
    double priorityScore;
    Vulnerability data;

    HeapElement() : vulnId(""), priorityScore(0.0) {}
    HeapElement(const std::string& id, double score, const Vulnerability& v)
        : vulnId(id), priorityScore(score), data(v) {}
};

/**
 * @brief Custom Indexed Binary Max-Heap implementation from scratch.
 * Does NOT use std::priority_queue.
 * 
 * Supports O(log n) dynamic priority update via external index tracking (Index Mapping).
 * 
 * Theoretical Complexities:
 *  - Peek Maximum:       O(1)
 *  - Extract Maximum:    O(log n)
 *  - Insert:             O(log n)
 *  - Update Priority:    O(log n) (Index-assisted via Hash Table pointer)
 *  - Remove arbitrary:   O(log n)
 */
class BinaryMaxHeap {
public:
    // Callback signature to notify Hash Table when element moves: (vulnId, newIndex)
    using IndexUpdateCallback = std::function<void(const std::string&, size_t)>;

    explicit BinaryMaxHeap(IndexUpdateCallback indexCallback = nullptr);
    ~BinaryMaxHeap() = default;

    void setIndexCallback(IndexUpdateCallback callback) {
        m_indexCallback = callback;
    }

    // Core Heap Operations
    void insert(const Vulnerability& vuln);
    HeapElement peekMax() const;
    HeapElement extractMax();
    bool updatePriority(size_t index, double newPriorityScore);
    bool updateElement(size_t index, const Vulnerability& updated);
    bool removeAt(size_t index);

    // Queries & State
    size_t getSize() const { return m_tree.size(); }
    bool isEmpty() const { return m_tree.empty(); }
    void clear();

    // Verification method for academic testing (validates Max-Heap invariant)
    bool validateHeapProperty() const;

    const std::vector<HeapElement>& getRawElements() const { return m_tree; }

    // Academic Operation Counters — live statistics for presentation
    struct OpStats {
        size_t totalInserts    = 0;
        size_t totalExtracts   = 0;
        size_t totalComparisons= 0;
        size_t totalSwaps      = 0;
        size_t lastOpComparisons = 0;  // comparisons in the most recent operation
        size_t lastOpSwaps       = 0;  // swaps in the most recent operation
        std::string lastOpName   = "none";
        void resetLast() { lastOpComparisons = 0; lastOpSwaps = 0; }
    };
    const OpStats& getStats() const { return m_stats; }
    void resetStats() { m_stats = OpStats{}; }

private:
    void siftUp(size_t index);
    void siftDown(size_t index);
    void swapElements(size_t i, size_t j);

    size_t parent(size_t i) const { return (i - 1) / 2; }
    size_t leftChild(size_t i) const { return 2 * i + 1; }
    size_t rightChild(size_t i) const { return 2 * i + 2; }

    std::vector<HeapElement> m_tree;
    IndexUpdateCallback m_indexCallback;
    mutable OpStats m_stats;
};

} // namespace CyberGuard

#include "BinaryMaxHeap.h"
#include <algorithm>
#include <iostream>

namespace CyberGuard {

BinaryMaxHeap::BinaryMaxHeap(IndexUpdateCallback indexCallback)
    : m_indexCallback(indexCallback) {}

void BinaryMaxHeap::clear() {
    m_tree.clear();
    m_stats = OpStats{};
}

void BinaryMaxHeap::swapElements(size_t i, size_t j) {
    std::swap(m_tree[i], m_tree[j]);
    m_stats.totalSwaps++;
    m_stats.lastOpSwaps++;

    // Notify hash table of the new indices for both elements (Index tracking)
    if (m_indexCallback) {
        m_indexCallback(m_tree[i].vulnId, i);
        m_indexCallback(m_tree[j].vulnId, j);
    }
}

void BinaryMaxHeap::siftUp(size_t index) {
    while (index > 0) {
        m_stats.totalComparisons++;
        m_stats.lastOpComparisons++;
        if (m_tree[parent(index)].priorityScore < m_tree[index].priorityScore) {
            swapElements(index, parent(index));
            index = parent(index);
        } else {
            break;
        }
    }
    // Final position notification
    if (m_indexCallback && index < m_tree.size()) {
        m_indexCallback(m_tree[index].vulnId, index);
    }
}

void BinaryMaxHeap::siftDown(size_t index) {
    size_t size = m_tree.size();

    while (true) {
        size_t maxIndex = index;
        size_t l = leftChild(index);
        size_t r = rightChild(index);

        if (l < size) {
            m_stats.totalComparisons++;
            m_stats.lastOpComparisons++;
            if (m_tree[l].priorityScore > m_tree[maxIndex].priorityScore) {
                maxIndex = l;
            }
        }
        if (r < size) {
            m_stats.totalComparisons++;
            m_stats.lastOpComparisons++;
            if (m_tree[r].priorityScore > m_tree[maxIndex].priorityScore) {
                maxIndex = r;
            }
        }

        if (index != maxIndex) {
            swapElements(index, maxIndex);
            index = maxIndex;
        } else {
            break;
        }
    }
    // Final position notification
    if (m_indexCallback && index < m_tree.size()) {
        m_indexCallback(m_tree[index].vulnId, index);
    }
}

void BinaryMaxHeap::insert(const Vulnerability& vuln) {
    m_stats.resetLast();
    m_stats.lastOpName = "insert(" + vuln.id + ")";
    m_stats.totalInserts++;

    double score = vuln.calculatePriority();
    m_tree.emplace_back(vuln.id, score, vuln);
    size_t newIndex = m_tree.size() - 1;

    if (m_indexCallback) {
        m_indexCallback(vuln.id, newIndex);
    }

    siftUp(newIndex);
}

HeapElement BinaryMaxHeap::peekMax() const {
    if (m_tree.empty()) {
        throw std::runtime_error("Heap is empty: cannot peekMax()");
    }
    return m_tree[0];
}

HeapElement BinaryMaxHeap::extractMax() {
    if (m_tree.empty()) {
        throw std::runtime_error("Heap is empty: cannot extractMax()");
    }

    m_stats.resetLast();
    m_stats.lastOpName = "extractMax";
    m_stats.totalExtracts++;

    HeapElement root = m_tree[0];
    size_t lastIdx = m_tree.size() - 1;

    if (lastIdx > 0) {
        m_tree[0] = m_tree[lastIdx];
        m_tree.pop_back();
        if (m_indexCallback) {
            m_indexCallback(m_tree[0].vulnId, 0);
        }
        siftDown(0);
    } else {
        m_tree.pop_back();
    }

    return root;
}

bool BinaryMaxHeap::updatePriority(size_t index, double newPriorityScore) {
    if (index >= m_tree.size()) {
        return false;
    }

    m_stats.resetLast();
    m_stats.lastOpName = "updatePriority";

    double oldScore = m_tree[index].priorityScore;
    m_tree[index].priorityScore = newPriorityScore;
    m_tree[index].data.riskScore = newPriorityScore;

    if (newPriorityScore > oldScore) {
        siftUp(index);
    } else if (newPriorityScore < oldScore) {
        siftDown(index);
    }
    return true;
}

bool BinaryMaxHeap::updateElement(size_t index, const Vulnerability& updated) {
    if (index >= m_tree.size()) {
        return false;
    }

    m_stats.resetLast();
    m_stats.lastOpName = "updateElement(" + updated.id + ")";

    double oldScore = m_tree[index].priorityScore;
    double newScore = updated.riskScore;
    m_tree[index].data = updated;
    m_tree[index].priorityScore = newScore;

    if (newScore > oldScore) {
        siftUp(index);
    } else if (newScore < oldScore) {
        siftDown(index);
    }
    return true;
}

bool BinaryMaxHeap::removeAt(size_t index) {
    if (index >= m_tree.size()) {
        return false;
    }

    m_stats.resetLast();
    m_stats.lastOpName = "removeAt";

    size_t lastIdx = m_tree.size() - 1;
    if (index == lastIdx) {
        m_tree.pop_back();
        return true;
    }

    // Move last element to index, then sift
    m_tree[index] = m_tree[lastIdx];
    m_tree.pop_back();

    if (m_indexCallback && index < m_tree.size()) {
        m_indexCallback(m_tree[index].vulnId, index);
    }

    // Restore heap invariant
    siftDown(index);
    siftUp(index);
    return true;
}

bool BinaryMaxHeap::validateHeapProperty() const {
    size_t size = m_tree.size();
    for (size_t i = 0; i < size; ++i) {
        size_t l = leftChild(i);
        size_t r = rightChild(i);

        if (l < size && m_tree[i].priorityScore < m_tree[l].priorityScore) {
            return false;
        }
        if (r < size && m_tree[i].priorityScore < m_tree[r].priorityScore) {
            return false;
        }
    }
    return true;
}

} // namespace CyberGuard

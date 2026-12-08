#pragma once
#include <string>
#include <vector>
#include <stdexcept>
#include <functional>
#include "../domain/models/Vulnerability.h"

namespace CyberGuard {

/**
 * @brief Custom Hash Table Node for Separate Chaining collision resolution.
 * Strictly implemented from scratch for academic evaluation.
 * Does NOT use std::unordered_map or std::map.
 */
struct HashNode {
    std::string key;                  // VULN-ID (e.g. "VULN-1001")
    Vulnerability record;             // The vulnerability data record
    size_t heapIndex;                 // Position of this record inside the Binary Max-Heap
    HashNode* next;                   // Pointer for collision chain

    HashNode(const std::string& k, const Vulnerability& rec, size_t hIndex)
        : key(k), record(rec), heapIndex(hIndex), next(nullptr) {}
};

/**
 * @brief Custom Hash Table with Separate Chaining and Dynamic Resizing (Rehashing).
 * 
 * Theoretical Complexities:
 *  - Search by VULN-ID: O(1) average, O(n) worst-case (all colliding)
 *  - Insert / Upsert:   O(1) average
 *  - Delete:            O(1) average
 *  - Heap-index update: O(1) average
 */
class CustomHashTable {
public:
    explicit CustomHashTable(size_t initialCapacity = 64, double maxLoadFactor = 0.75);
    ~CustomHashTable();

    // Prevent copying to manage raw pointers safely
    CustomHashTable(const CustomHashTable&) = delete;
    CustomHashTable& operator=(const CustomHashTable&) = delete;

    // Core Operations
    bool insert(const std::string& key, const Vulnerability& record, size_t heapIndex);
    HashNode* search(const std::string& key) const;
    bool remove(const std::string& key);
    bool updateHeapIndex(const std::string& key, size_t newHeapIndex);
    bool updateRecord(const std::string& key, const Vulnerability& updatedRecord);

    // Diagnostics & Metrics for Academic Defense
    size_t getSize() const { return m_size; }
    size_t getCapacity() const { return m_capacity; }
    double getCurrentLoadFactor() const { return static_cast<double>(m_size) / m_capacity; }
    size_t getCollisionCount() const { return m_collisionCount; }
    size_t getRehashCount() const { return m_rehashCount; }
    void clear();

    // Get all records (for UI rendering and synchronization)
    std::vector<Vulnerability> getAllRecords() const;

private:
    size_t hashFunction(const std::string& key) const;
    void rehash();

    HashNode** m_buckets;             // Array of pointers to HashNode chains
    size_t m_capacity;                // Current number of buckets
    size_t m_size;                    // Total number of inserted elements
    double m_maxLoadFactor;           // Threshold before triggering rehash
    size_t m_collisionCount;          // Track collisions for academic analysis
    size_t m_rehashCount;             // Track number of dynamic resizing events
};

} // namespace CyberGuard

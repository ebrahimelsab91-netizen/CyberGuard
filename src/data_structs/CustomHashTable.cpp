#include "CustomHashTable.h"
#include <iostream>

namespace CyberGuard {

CustomHashTable::CustomHashTable(size_t initialCapacity, double maxLoadFactor)
    : m_capacity(initialCapacity), m_size(0), m_maxLoadFactor(maxLoadFactor), m_collisionCount(0), m_rehashCount(0) {
    if (m_capacity == 0) m_capacity = 16;
    m_buckets = new HashNode*[m_capacity];
    for (size_t i = 0; i < m_capacity; ++i) {
        m_buckets[i] = nullptr;
    }
}

CustomHashTable::~CustomHashTable() {
    clear();
    delete[] m_buckets;
}

void CustomHashTable::clear() {
    if (!m_buckets) return;
    for (size_t i = 0; i < m_capacity; ++i) {
        HashNode* current = m_buckets[i];
        while (current != nullptr) {
            HashNode* toDelete = current;
            current = current->next;
            delete toDelete;
        }
        m_buckets[i] = nullptr;
    }
    m_size = 0;
    m_collisionCount = 0;
}

/**
 * @brief DJB2 Hash Algorithm (Daniel J. Bernstein)
 * Widely regarded in academic literature for excellent bit distribution on strings.
 */
size_t CustomHashTable::hashFunction(const std::string& key) const {
    unsigned long hash = 5381;
    for (char c : key) {
        hash = ((hash << 5) + hash) + static_cast<unsigned char>(c); /* hash * 33 + c */
    }
    return hash % m_capacity;
}

bool CustomHashTable::insert(const std::string& key, const Vulnerability& record, size_t heapIndex) {
    // Check load factor and rehash if necessary
    if (getCurrentLoadFactor() >= m_maxLoadFactor) {
        rehash();
    }

    size_t bucketIndex = hashFunction(key);
    HashNode* current = m_buckets[bucketIndex];

    // Check if key already exists in bucket (update existing)
    while (current != nullptr) {
        if (current->key == key) {
            current->record = record;
            current->heapIndex = heapIndex;
            return false; // Updated existing
        }
        current = current->next;
    }

    // New insertion: track collision if chain is non-empty
    if (m_buckets[bucketIndex] != nullptr) {
        m_collisionCount++;
    }

    // Insert at the head of the chain (O(1))
    HashNode* newNode = new HashNode(key, record, heapIndex);
    newNode->next = m_buckets[bucketIndex];
    m_buckets[bucketIndex] = newNode;
    m_size++;
    return true; // Newly inserted
}

HashNode* CustomHashTable::search(const std::string& key) const {
    size_t bucketIndex = hashFunction(key);
    HashNode* current = m_buckets[bucketIndex];

    while (current != nullptr) {
        if (current->key == key) {
            return current; // O(1) avg
        }
        current = current->next;
    }
    return nullptr; // Not found
}

bool CustomHashTable::remove(const std::string& key) {
    size_t bucketIndex = hashFunction(key);
    HashNode* current = m_buckets[bucketIndex];
    HashNode* prev = nullptr;

    while (current != nullptr) {
        if (current->key == key) {
            if (prev == nullptr) {
                m_buckets[bucketIndex] = current->next;
            } else {
                prev->next = current->next;
            }
            delete current;
            m_size--;
            return true;
        }
        prev = current;
        current = current->next;
    }
    return false;
}

bool CustomHashTable::updateHeapIndex(const std::string& key, size_t newHeapIndex) {
    HashNode* node = search(key);
    if (node) {
        node->heapIndex = newHeapIndex;
        return true;
    }
    return false;
}

bool CustomHashTable::updateRecord(const std::string& key, const Vulnerability& updatedRecord) {
    HashNode* node = search(key);
    if (node) {
        node->record = updatedRecord;
        return true;
    }
    return false;
}

void CustomHashTable::rehash() {
    size_t oldCapacity = m_capacity;
    HashNode** oldBuckets = m_buckets;

    m_capacity = oldCapacity * 2;
    m_rehashCount++;
    m_buckets = new HashNode*[m_capacity];
    for (size_t i = 0; i < m_capacity; ++i) {
        m_buckets[i] = nullptr;
    }

    m_size = 0;
    m_collisionCount = 0;

    for (size_t i = 0; i < oldCapacity; ++i) {
        HashNode* current = oldBuckets[i];
        while (current != nullptr) {
            HashNode* next = current->next;
            insert(current->key, current->record, current->heapIndex);
            delete current;
            current = next;
        }
    }
    delete[] oldBuckets;
}

std::vector<Vulnerability> CustomHashTable::getAllRecords() const {
    std::vector<Vulnerability> records;
    records.reserve(m_size);
    for (size_t i = 0; i < m_capacity; ++i) {
        HashNode* current = m_buckets[i];
        while (current != nullptr) {
            records.push_back(current->record);
            current = current->next;
        }
    }
    return records;
}

} // namespace CyberGuard

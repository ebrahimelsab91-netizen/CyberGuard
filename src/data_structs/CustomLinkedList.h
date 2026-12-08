#pragma once
#include <cstddef>
#include <stdexcept>
#include <utility>
#include <vector>

namespace CyberGuard {

/**
 * @brief Custom Doubly Linked List implemented from scratch (no std::list).
 * Supports O(1) insertion/deletion at both ends, O(n) linear traversal/search,
 * and full Rule-of-Five memory safety.
 */
template <typename T>
class CustomLinkedList {
public:
    struct Node {
        T data;
        Node* prev = nullptr;
        Node* next = nullptr;

        explicit Node(const T& val) : data(val) {}
        explicit Node(T&& val) : data(std::move(val)) {}
    };

    CustomLinkedList() = default;

    ~CustomLinkedList() {
        clear();
    }

    // Copy constructor (deep copy)
    CustomLinkedList(const CustomLinkedList& other) {
        for (Node* curr = other.m_head; curr != nullptr; curr = curr->next) {
            pushBack(curr->data);
        }
    }

    // Copy assignment
    CustomLinkedList& operator=(const CustomLinkedList& other) {
        if (this != &other) {
            clear();
            for (Node* curr = other.m_head; curr != nullptr; curr = curr->next) {
                pushBack(curr->data);
            }
        }
        return *this;
    }

    // Move constructor
    CustomLinkedList(CustomLinkedList&& other) noexcept
        : m_head(other.m_head), m_tail(other.m_tail), m_size(other.m_size) {
        other.m_head = nullptr;
        other.m_tail = nullptr;
        other.m_size = 0;
    }

    // Move assignment
    CustomLinkedList& operator=(CustomLinkedList&& other) noexcept {
        if (this != &other) {
            clear();
            m_head = other.m_head;
            m_tail = other.m_tail;
            m_size = other.m_size;
            other.m_head = nullptr;
            other.m_tail = nullptr;
            other.m_size = 0;
        }
        return *this;
    }

    void pushFront(const T& value) {
        Node* node = new Node(value);
        node->next = m_head;
        if (m_head) {
            m_head->prev = node;
        } else {
            m_tail = node;
        }
        m_head = node;
        ++m_size;
    }

    void pushBack(const T& value) {
        Node* node = new Node(value);
        node->prev = m_tail;
        if (m_tail) {
            m_tail->next = node;
        } else {
            m_head = node;
        }
        m_tail = node;
        ++m_size;
    }

    void pushBack(T&& value) {
        Node* node = new Node(std::move(value));
        node->prev = m_tail;
        if (m_tail) {
            m_tail->next = node;
        } else {
            m_head = node;
        }
        m_tail = node;
        ++m_size;
    }

    T popFront() {
        if (!m_head) {
            throw std::out_of_range("CustomLinkedList::popFront on empty list");
        }
        Node* oldHead = m_head;
        T value = std::move(oldHead->data);
        m_head = oldHead->next;
        if (m_head) {
            m_head->prev = nullptr;
        } else {
            m_tail = nullptr;
        }
        delete oldHead;
        --m_size;
        return value;
    }

    T popBack() {
        if (!m_tail) {
            throw std::out_of_range("CustomLinkedList::popBack on empty list");
        }
        Node* oldTail = m_tail;
        T value = std::move(oldTail->data);
        m_tail = oldTail->prev;
        if (m_tail) {
            m_tail->next = nullptr;
        } else {
            m_head = nullptr;
        }
        delete oldTail;
        --m_size;
        return value;
    }

    T& front() {
        if (!m_head) throw std::out_of_range("CustomLinkedList::front on empty list");
        return m_head->data;
    }

    const T& front() const {
        if (!m_head) throw std::out_of_range("CustomLinkedList::front on empty list");
        return m_head->data;
    }

    T& back() {
        if (!m_tail) throw std::out_of_range("CustomLinkedList::back on empty list");
        return m_tail->data;
    }

    const T& back() const {
        if (!m_tail) throw std::out_of_range("CustomLinkedList::back on empty list");
        return m_tail->data;
    }

    template <typename Predicate>
    bool removeFirstIf(Predicate pred) {
        for (Node* curr = m_head; curr != nullptr; curr = curr->next) {
            if (pred(curr->data)) {
                if (curr->prev) curr->prev->next = curr->next;
                else m_head = curr->next;

                if (curr->next) curr->next->prev = curr->prev;
                else m_tail = curr->prev;

                delete curr;
                --m_size;
                return true;
            }
        }
        return false;
    }

    template <typename Predicate>
    T* findIf(Predicate pred) {
        for (Node* curr = m_head; curr != nullptr; curr = curr->next) {
            if (pred(curr->data)) return &(curr->data);
        }
        return nullptr;
    }

    std::vector<T> toVector() const {
        std::vector<T> result;
        result.reserve(m_size);
        for (Node* curr = m_head; curr != nullptr; curr = curr->next) {
            result.push_back(curr->data);
        }
        return result;
    }

    void clear() {
        Node* curr = m_head;
        while (curr != nullptr) {
            Node* nextNode = curr->next;
            delete curr;
            curr = nextNode;
        }
        m_head = nullptr;
        m_tail = nullptr;
        m_size = 0;
    }

    bool empty() const { return m_size == 0; }
    size_t size() const { return m_size; }
    const Node* headNode() const { return m_head; }
    const Node* tailNode() const { return m_tail; }

private:
    Node* m_head = nullptr;
    Node* m_tail = nullptr;
    size_t m_size = 0;
};

/**
 * @brief Custom FIFO Queue backed by CustomLinkedList<T> (replaces std::queue).
 * Guarantees O(1) enqueue and O(1) dequeue.
 */
template <typename T>
class CustomQueue {
public:
    void enqueue(const T& value) { m_list.pushBack(value); }
    void enqueue(T&& value) { m_list.pushBack(std::move(value)); }
    T dequeue() { return m_list.popFront(); }
    T& front() { return m_list.front(); }
    const T& front() const { return m_list.front(); }
    bool empty() const { return m_list.empty(); }
    size_t size() const { return m_list.size(); }
    void clear() { m_list.clear(); }

private:
    CustomLinkedList<T> m_list;
};

} // namespace CyberGuard

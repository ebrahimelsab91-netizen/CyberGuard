#pragma once
#include <cstddef>
#include <utility>
#include <vector>

namespace CyberGuard {

namespace detail {

template <typename T, typename Compare>
void mergeRange(std::vector<T>& arr, size_t left, size_t mid, size_t right, Compare comp, std::vector<T>& buffer) {
    size_t i = left;
    size_t j = mid + 1;
    size_t k = 0;

    while (i <= mid && j <= right) {
        // Stable comparison: prefer left element when comp(right, left) is false
        if (!comp(arr[j], arr[i])) {
            buffer[k++] = std::move(arr[i++]);
        } else {
            buffer[k++] = std::move(arr[j++]);
        }
    }
    while (i <= mid) {
        buffer[k++] = std::move(arr[i++]);
    }
    while (j <= right) {
        buffer[k++] = std::move(arr[j++]);
    }

    for (size_t idx = 0; idx < k; ++idx) {
        arr[left + idx] = std::move(buffer[idx]);
    }
}

template <typename T, typename Compare>
void mergeSortImpl(std::vector<T>& arr, size_t left, size_t right, Compare comp, std::vector<T>& buffer) {
    if (left >= right) return;
    size_t mid = left + (right - left) / 2;
    mergeSortImpl(arr, left, mid, comp, buffer);
    mergeSortImpl(arr, mid + 1, right, comp, buffer);
    mergeRange(arr, left, mid, right, comp, buffer);
}

template <typename T, typename Compare>
size_t partitionRange(std::vector<T>& arr, size_t low, size_t high, Compare comp) {
    // Median-of-three pivot selection to avoid O(n^2) on already-sorted arrays
    size_t mid = low + (high - low) / 2;
    if (comp(arr[mid], arr[low])) std::swap(arr[mid], arr[low]);
    if (comp(arr[high], arr[low])) std::swap(arr[high], arr[low]);
    if (comp(arr[mid], arr[high])) std::swap(arr[mid], arr[high]);

    const T pivot = arr[high];
    size_t i = low;
    for (size_t j = low; j < high; ++j) {
        if (comp(arr[j], pivot)) {
            std::swap(arr[i], arr[j]);
            ++i;
        }
    }
    std::swap(arr[i], arr[high]);
    return i;
}

template <typename T, typename Compare>
void quickSortImpl(std::vector<T>& arr, size_t low, size_t high, Compare comp) {
    if (low >= high) return;
    size_t p = partitionRange(arr, low, high, comp);
    if (p > 0) quickSortImpl(arr, low, p - 1, comp);
    quickSortImpl(arr, p + 1, high, comp);
}

} // namespace detail

/**
 * @brief Custom Stable Merge Sort implemented from scratch (replaces std::sort).
 * Time Complexity: O(n log n) worst, average, and best case.
 * Space Complexity: O(n) auxiliary buffer.
 */
template <typename T, typename Compare>
void customMergeSort(std::vector<T>& arr, Compare comp) {
    if (arr.size() < 2) return;
    std::vector<T> buffer(arr.size());
    detail::mergeSortImpl(arr, 0, arr.size() - 1, comp, buffer);
}

/**
 * @brief Custom In-Place Quick Sort with Median-of-Three pivot selection.
 * Time Complexity: O(n log n) average, O(n^2) worst case.
 * Space Complexity: O(log n) recursion stack.
 */
template <typename T, typename Compare>
void customQuickSort(std::vector<T>& arr, Compare comp) {
    if (arr.size() < 2) return;
    detail::quickSortImpl(arr, 0, arr.size() - 1, comp);
}

/**
 * @brief Custom Iterative Binary Search on a sorted vector.
 * Time Complexity: O(log n).
 * @param arr Sorted vector according to the ordering defined by getKey(element).
 * @param targetKey Key value to search for.
 * @param getKey Callable returning the key of an element (must match sort order: ascending).
 * @return Index of matching element, or -1 if not found.
 */
template <typename T, typename Key, typename KeyExtractor>
int customBinarySearch(const std::vector<T>& arr, const Key& targetKey, KeyExtractor getKey) {
    if (arr.empty()) return -1;
    int left = 0;
    int right = static_cast<int>(arr.size()) - 1;

    while (left <= right) {
        int mid = left + (right - left) / 2;
        const auto midKey = getKey(arr[static_cast<size_t>(mid)]);
        if (midKey == targetKey) {
            return mid;
        }
        if (midKey < targetKey) {
            left = mid + 1;
        } else {
            right = mid - 1;
        }
    }
    return -1;
}

/**
 * @brief Custom Binary Search Lower Bound on a descending-sorted vector (e.g., riskScore >= minScore).
 * Returns the count of prefix elements whose key >= minKey in O(log n).
 */
template <typename T, typename Key, typename KeyExtractor>
size_t customBinaryCountAtLeastDesc(const std::vector<T>& descArr, const Key& minKey, KeyExtractor getKey) {
    size_t left = 0;
    size_t right = descArr.size();
    while (left < right) {
        size_t mid = left + (right - left) / 2;
        if (getKey(descArr[mid]) >= minKey) {
            left = mid + 1;
        } else {
            right = mid;
        }
    }
    return left;
}

} // namespace CyberGuard

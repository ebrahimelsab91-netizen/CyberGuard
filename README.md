# CyberGuard — Vulnerability Management & Prioritization Platform

Academic Data Structures & Algorithms project — **Innovation University**
Built with **C++17**, **Qt 6 Widgets**, **CMake (Ninja)** and **SQLite**.

## Team

| # | Student Name | University ID |
|---|--------------|---------------|
| 1 | Ebrahim Ali Ebrahim | 25030054 |
| 2 | Omar Mohmed Abdelbadea | 25030022 |
| 3 | Mohamed Ramadan Zidan | 25030448 |
| 4 | Abdelrahman Seleem Mohamed | 25030166 |
| 5 | Yousef Ehab Mohamed | 25030072 |

**Group:** 65 | **GitHub:** https://github.com/ebrahimelsab91-netizen/CyberGuard

## Problem

Security teams receive hundreds of vulnerabilities and must decide **which one to fix first**.
CyberGuard stores vulnerabilities, scores them with a priority formula (severity, exposure,
exploitability and SLA time left), always shows the most critical one instantly, and simulates how
an attacker could move through the network between assets.

## Custom Data Structures & Algorithms (written from scratch — no STL containers/algorithms for the core logic)

| Component | File | What it does | Complexity |
|-----------|------|--------------|------------|
| Binary Max-Heap | `src/data_structs/BinaryMaxHeap.h/.cpp` | Priority queue of vulnerabilities, index callback, live operation counters | peek $O(1)$, insert / extract / update / remove $O(\log n)$ |
| Hash Table | `src/data_structs/CustomHashTable.h/.cpp` | DJB2 hash, separate chaining, rehash at load factor 0.75, stores `heapIndex` of each record | search / insert / delete $O(1)$ average |
| Directed Graph | `src/data_structs/CustomDirectedGraph.h/.cpp` | Network topology: BFS blast radius, Dijkstra attack path, DFS cycle detection | see report, section 5 |
| Doubly Linked List & Queue | `src/data_structs/CustomLinkedList.h` | Rule-of-Five list and FIFO queue (used by BFS) | push/pop at both ends $O(1)$ |
| Merge Sort, Quick Sort, Binary Search | `src/data_structs/CustomAlgorithms.h` | Stable merge sort, median-of-three quick sort, iterative binary search | $O(n \log n)$, $O(n \log n)$ avg, $O(\log n)$ |

**How they work together:** the Hash Table finds a vulnerability by ID in $O(1)$ and tells the Heap
exactly where it sits (`heapIndex`), so a priority change costs $O(\log n)$ instead of scanning the whole list.

## Features

- Vulnerability dashboard, Arabic (RTL) / English (LTR) switching, severity distribution bar
- URL & File Scanner (VirusTotal v3 API, MD5/SHA-256, magic bytes, drag & drop)
- Device Scanner + SQLite Quarantine Vault
- Live CVE Lookup (NIST NVD v2.0 API)
- Interactive network graph: attack path simulator and blast radius (`QGraphicsView`)
- Full audit trail with CSV / PDF export, CSV import (`sample_vulnerabilities.csv`)

## Project Structure

```text
CyberGuard/
├── src/
│   ├── data_structs/   Heap, Hash Table, Graph, Linked List/Queue, Sorting & Search
│   ├── domain/         VulnerabilityEngine, scanners, CVE service, models
│   ├── persistence/    DatabaseManager (SQLite)
│   ├── ui/             Qt windows and dialogs
│   └── main.cpp
├── tests/              test_data_structures.cpp (13 test suites, no Qt needed)
├── docs/
│   ├── Project_Report.pdf
│   └── Presentation.pptx
├── sample_vulnerabilities.csv
├── CMakeLists.txt, CMakePresets.json
└── reconfig.bat, build.bat, run.bat
```

## How to Build & Run (Windows)

### Prerequisites
- Visual Studio 2022 / 2026 with the **Desktop development with C++** workload (MSVC x64)
- **Qt 6.8.0** (`msvc2022_64`) installed in `C:\Qt\6.8.0\msvc2022_64`
- **CMake 3.20+** and **Ninja**

### Steps
1. Open the project folder. If your Visual Studio or Qt path is different, edit the paths inside
   `reconfig.bat` and `build.bat` first.
2. Configure (first time only):
   ```bat
   reconfig.bat
   ```
3. Build `CyberGuard.exe` and `test_data_structures.exe`:
   ```bat
   build.bat
   ```
4. Run the application (the database `cyberguard.db` is created and seeded automatically on first run):
   ```bat
   run.bat
   ```

### Run the tests (no GUI)
```bat
build\test_data_structures.exe
```
Expected last line: `>>> ALL 13 ACADEMIC VERIFICATION SUITES PASSED WITH 100% SUCCESS <<<`

The tests only need a C++17 compiler, so they can also be built without Qt:
```bash
g++ -std=c++17 -I. -o tests_run tests/test_data_structures.cpp \
    src/data_structs/CustomHashTable.cpp src/data_structs/BinaryMaxHeap.cpp \
    src/data_structs/CustomDirectedGraph.cpp && ./tests_run
```

## Documentation

- `docs/Project_Report.pdf` — problem, design, data structures, algorithms, complexity analysis, test cases, screenshots
- `docs/Presentation.pptx` — short presentation of the idea, design and decisions

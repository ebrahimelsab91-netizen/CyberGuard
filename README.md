# CyberGuard — Vulnerability Management & Prioritization Platform

Academic cybersecurity & data structures project built with **C++17**, **Qt6 Widgets**, **CMake (Ninja)**, and **SQLite** for **Innovation University**.

## Custom Data Structures & Algorithms (From Scratch)
- **Binary Max-Heap (`src/data_structs/BinaryMaxHeap.h/.cpp`)**: $O(1)$ peek max, $O(\log n)$ insert/extract/update with live operation metrics.
- **Custom Hash Table (`src/data_structs/CustomHashTable.h/.cpp`)**: DJB2 hashing, Separate Chaining, dynamic rehashing at load factor `0.75`, and bidirectional `heapIndex` synchronization.
- **Custom Directed Graph (`src/data_structs/CustomDirectedGraph.h/.cpp`)**: BFS blast radius, Dijkstra least-resistance attack path, and DFS cycle detection.
- **Custom Doubly Linked List & Queue (`src/data_structs/CustomLinkedList.h`)**: Rule-of-Five doubly linked list and FIFO queue powering BFS.
- **Custom Sorting & Binary Search (`src/data_structs/CustomAlgorithms.h`)**: Stable Merge Sort ($O(n \log n)$), Median-of-Three Quick Sort, and iterative Binary Search ($O(\log n)$).

## Features
- Vulnerability dashboard with RTL Arabic / LTR English switching and severity distribution bar
- URL & File Scanner (VirusTotal v3 API, MD5/SHA-256, Magic Bytes, Drag & Drop)
- Windows Defender-style Device Scanner + SQLite Quarantine Vault
- Live CVE Lookup (NIST NVD v2.0 API)
- Interactive Network Graph Attack Path Simulator (`QGraphicsView`)
- Full Audit Trail & CSV/PDF export

## How to Build & Run (Windows)
### Prerequisites
- **Visual Studio 2022/2026** (MSVC x64 C++17 toolchain)
- **Qt 6.8.0** (`msvc2022_64`)
- **CMake 3.20+** & **Ninja**

### Steps
1. Open the project folder and adjust paths in `reconfig.bat` / `build.bat` if your Qt or Visual Studio installation path differs.
2. Configure CMake (first time only):
   ```bat
   reconfig.bat
   ```
3. Build `CyberGuard.exe` and `test_data_structures.exe`:
   ```bat
   build.bat
   ```
4. Run the application:
   ```bat
   run.bat
   ```
   Or run the academic verification test suite:
   ```bat
   build\test_data_structures.exe
   ```

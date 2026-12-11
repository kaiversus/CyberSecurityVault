---
title: "Windows Section Objects / File Mapping"
aliases:
  - Section Objects
  - File Mapping
  - SEC_IMAGE
  - SEC_IMAGE_NO_EXECUTE
  - PsSetLoadImageNotifyRoutine
tags:
  - cyber-security
  - windows-internals
  - kernel-objects
  - memory-management
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[KnownDlls]]"
  - "[[NTDLL Unhooking]]"
  - "[[Portable Executable (PE) Format]]"
  - "[[Virtual Memory Protections]]"
---

# Windows Section Objects / File Mapping

> [!abstract] Định nghĩa
> **Section Object** là đối tượng lõi của nhân Windows đại diện cho một vùng bộ nhớ được hậu thuẫn bởi tệp trên đĩa hoặc tệp phân trang hệ thống (*paging file*), có thể ánh xạ (*map / File Mapping*) vào không gian địa chỉ ảo của một hay nhiều tiến trình qua `CreateFileMapping` / `MapViewOfFile`. Khi ánh xạ tệp PE, việc chọn cờ `SEC_COMMIT`, `SEC_IMAGE` hay **`SEC_IMAGE_NO_EXECUTE`** quyết định trực tiếp cả bố cục căn chỉnh section (`0x400` vs. `0x1000`) lẫn việc có kích hoạt callback nhân `PsSetLoadImageNotifyRoutine` hay không.

---

## 1. File Mapping vs. Raw File I/O trên tệp PE

```mermaid
flowchart LR
    Disk["Tệp PE trên đĩa<br/>(.text tại File Offset 0x400)"]
    Disk -- "ReadFile()" --> Raw["Bộ đệm Heap (Raw Disk Layout)<br/>.text ở +0x400 (hoặc +0x1000 tùy build)"]
    Disk -- "CreateFileMapping (PAGE_READONLY + SEC_IMAGE_NO_EXECUTE)<br/>MapViewOfFile (FILE_MAP_READ)" --> Mapped["Khung nhìn đã ánh xạ (Memory Layout)<br/>.text nằm đúng VirtualAddress (+0x1000)<br/>Không kích hoạt PsSetLoadImageNotifyRoutine"]
```

- **Đọc tệp thô (`CreateFile` + `ReadFile`):** Giữ nguyên bố cục đĩa (`PointerToRawData` căn theo `FileAlignment`, thường `0x400`; xem [[Portable Executable (PE) Format]]).
- **Ánh xạ ảnh PE (`CreateFileMapping` + `MapViewOfFile`):** Nhân tự phân tích PE Header và giãn mọi section về đúng `VirtualAddress` (`0x1000`).

---

## 2. So sánh `SEC_COMMIT`, `SEC_IMAGE` và `SEC_IMAGE_NO_EXECUTE`

| Cờ thuộc tính | Giá trị Hex | Bố cục căn chỉnh | Kích hoạt `PsSetLoadImageNotifyRoutine`? | Cho phép thực thi mã? |
| :--- | :--- | :--- | :---: | :---: |
| **`SEC_COMMIT`** *(mặc định dữ liệu)* | `0x08000000` | Raw file layout (`0x400`) | Không | Không |
| **`SEC_IMAGE`** | `0x01000000` | PE Section Alignment (`0x1000`) | **Có** | Có |
| **`SEC_IMAGE_NO_EXECUTE`** | `0x11000000` | PE Section Alignment (`0x1000`) | **Không** | Không (chỉ đọc dữ liệu) |

Từ Windows 8 / Server 2012, cờ **`SEC_IMAGE_NO_EXECUTE`** (bắt buộc đi kèm `PAGE_READONLY`) cho phép ánh xạ tệp PE theo đúng bố cục bộ nhớ ảo `0x1000` mà **không kích hoạt `PsSetLoadImageNotifyRoutine`**.

```cpp
// Ánh xạ tệp PE từ đĩa theo bố cục Section Alignment (0x1000) ở chế độ chỉ đọc phi thực thi
PVOID MapPeImageReadOnly(LPCSTR szFilePath, HANDLE* phFileOut, HANDLE* phSectionOut) {
    HANDLE hFile = CreateFileA(
        szFilePath, GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr
    );
    if (hFile == INVALID_HANDLE_VALUE) return nullptr;

    HANDLE hSection = CreateFileMappingA(
        hFile, nullptr, PAGE_READONLY | SEC_IMAGE_NO_EXECUTE, 0, 0, nullptr
    );
    if (!hSection) { CloseHandle(hFile); return nullptr; }

    PVOID pMappedView = MapViewOfFile(hSection, FILE_MAP_READ, 0, 0, 0);
    *phFileOut    = hFile;
    *phSectionOut = hSection;
    return pMappedView;
}
```

---

## 3. Góc nhìn phòng thủ và Telemetry

Dù `SEC_IMAGE_NO_EXECUTE` tránh được `PsSetLoadImageNotifyRoutine`, các **minifilter driver hệ thống tệp (`FltRegisterFilter`)** vẫn thấy đầy đủ yêu cầu `IRP_MJ_CREATE` mở `C:\Windows\System32\ntdll.dll`, đặc biệt dễ cảnh báo khi nối tiếp ngay sau đó là `VirtualProtect` trên `.text` của `ntdll.dll` ([[NTDLL Unhooking]]).

---

## Liên kết liên quan
- [[KnownDlls]]
- [[NTDLL Unhooking]]
- [[Portable Executable (PE) Format]]
- [[Virtual Memory Protections]]

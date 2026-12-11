---
title: "Process Environment Block (PEB)"
aliases:
  - PEB
  - PEB_LDR_DATA
  - InMemoryOrderModuleList
  - LDR_DATA_TABLE_ENTRY
  - CONTAINING_RECORD
  - PEB Traversal
tags:
  - cyber-security
  - windows-internals
  - memory-structures
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Thread Environment Block (TEB)]]"
  - "[[Hell's Gate]]"
  - "[[NTDLL Unhooking]]"
  - "[[Portable Executable (PE) Format]]"
  - "[[Export Address Table (EAT)]]"
  - "[[API Hashing]]"
  - "[[DLL Loader Lock (LdrpLoaderLock)]]"
---

# Process Environment Block (PEB)

> [!abstract] Định nghĩa
> **Process Environment Block (PEB)** là cấu trúc dữ liệu hệ thống của Windows (mỗi tiến trình sở hữu **một PEB duy nhất** dùng chung cho mọi luồng) được ánh xạ trực tiếp vào không gian địa chỉ user-mode. PEB chứa các siêu dữ liệu quan trọng do nhân cập nhật (`ImageBaseAddress`, `BeingDebugged`, tham số dòng lệnh và đặc biệt là con trỏ `Ldr` tới danh sách mọi DLL đã nạp) — cho phép chương trình (như [[Hell's Gate]] và [[NTDLL Unhooking]]) tự định vị địa chỉ nền của `ntdll.dll` mà không cần gọi `GetModuleHandle`.

---

## 1. Truy cập PEB và cấu trúc danh sách module `PEB_LDR_DATA`

Trên Windows x64, thanh ghi đoạn `GS:[0x60]` (MSVC intrinsic: `__readgsqword(0x60)`) trỏ thẳng tới **PEB** thông qua trường `ProcessEnvironmentBlock` của [[Thread Environment Block (TEB)|TEB]] (trên x86 32-bit là `FS:[0x30]` / `__readfsdword(0x30)`).

```mermaid
flowchart TD
    GS["GS:[0x60] (x64) / FS:[0x30] (x86)"] --> PEB["PEB (Process Environment Block)<br/>ImageBaseAddress, BeingDebugged, Ldr"]
    PEB -- "PEB->Ldr" --> LDR["PEB_LDR_DATA<br/>3 danh sách liên kết đôi vòng LIST_ENTRY"]
    LDR --> List["InMemoryOrderModuleList"]
    List --> E0["Mục 0: File thực thi chính (.exe)<br/>DllBase == PEB->ImageBaseAddress"]
    E0 --> E1["Mục 1: ntdll.dll<br/>(Luôn là DLL đầu tiên được nạp)"]
    E1 --> E2["Mục 2: kernel32.dll / kernelbase.dll ..."]
```

Bên trong `PEB_LDR_DATA`, mọi module đã ánh xạ được quản lý qua 3 danh sách `LIST_ENTRY`:
1. `InLoadOrderModuleList` — theo thứ tự nạp ban đầu.
2. `InMemoryOrderModuleList` — theo vị trí bộ nhớ ảo (khai báo sẵn trong `<winternl.h>`).
3. `InInitializationOrderModuleList` — theo thứ tự hoàn tất `DllMain`.

Mỗi nút nằm nhúng bên trong **`LDR_DATA_TABLE_ENTRY`** (`InMemoryOrderLinks`, `DllBase`, `FullDllName`, `BaseDllName`). Vì con trỏ `Flink` trỏ vào trường `InMemoryOrderLinks` nằm giữa cấu trúc (cách đầu cấu trúc `0x10` byte trên x64), Windows dùng macro **`CONTAINING_RECORD`** để tính lùi về đầu `LDR_DATA_TABLE_ENTRY`:

```cpp
#define CONTAINING_RECORD(address, type, field) \
    ((type *)((PCHAR)(address) - (ULONG_PTR)(&((type *)0)->field)))
```

---

## 2. Vị trí cố định của `ntdll.dll` và mã C++ lấy địa chỉ nền

Vì chính `ntdll.dll` chứa user-mode loader, Windows luôn ánh xạ `ntdll.dll` ở **Mục 1** (ngay sau `.exe` ở Mục 0). Do đó có thể lấy `DllBase` của `ntdll.dll` bằng lối tắt `Flink->Flink - 0x10` trên x64 mà không cần so sánh chuỗi tên:

```cpp
PVOID FetchLocalNtdllBaseAddress() {
#ifdef _WIN64
    PPEB pPeb = reinterpret_cast<PPEB>(__readgsqword(0x60));
#else
    PPEB pPeb = reinterpret_cast<PPEB>(__readfsdword(0x30));
#endif
    // Flink = Mục 0 (.exe); Flink->Flink = Mục 1 (ntdll.dll)
    // Trừ 0x10 (kích thước InLoadOrderLinks trên x64) để quay về đầu LDR_DATA_TABLE_ENTRY
    auto pLdrEntry = reinterpret_cast<PLDR_DATA_TABLE_ENTRY>(
        reinterpret_cast<PBYTE>(pPeb->Ldr->InMemoryOrderModuleList.Flink->Flink) - 0x10
    );
    return pLdrEntry->DllBase;
}
```

---

## 3. Góc nhìn phân tích và phòng thủ

- **Lý do ưu tiên PEB Traversal:** Tránh gọi `GetModuleHandleA("ntdll.dll")` (không tạo mục IAT và không đi qua `kernel32.dll`/`kernelbase.dll`).
- **Dấu vết điều tra số:** Dù đọc PEB là thao tác đọc RAM thuần túy không tạo sự kiện kernel, tổ hợp lệnh đọc `GS:[0x60]` kết hợp tự duyệt [[Export Address Table (EAT)]] là đặc trưng kinh điển của Position-Independent Code (PIC), custom loader, [[Hell's Gate]] và [[NTDLL Unhooking]].

---

## Liên kết liên quan
- [[Thread Environment Block (TEB)]]
- [[Hell's Gate]]
- [[NTDLL Unhooking]]
- [[Portable Executable (PE) Format]]
- [[Export Address Table (EAT)]]
- [[API Hashing]]
- [[DLL Loader Lock (LdrpLoaderLock)]]

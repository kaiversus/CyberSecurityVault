---
title: "Name Mangling / Symbol Decoration"
aliases:
  - Name Mangling
  - Symbol Decoration
  - Name Decoration
  - extern C
tags:
  - cyber-security
  - systems-programming
  - cpp
  - compilers
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Microsoft Macro Assembler (MASM)]]"
  - "[[DLL Export Mechanisms]]"
  - "[[Module-Definition (.def) Files]]"
  - "[[Hell's Gate]]"
  - "[[DLL Sideloading and DLL Proxying]]"
  - "[[Windows x64 Calling Convention]]"
---

# Name Mangling / Symbol Decoration

> [!abstract] Định nghĩa
> **Name Mangling** (MSVC gọi là **Symbol Decoration** / *Name Decoration*) là cơ chế trình biên dịch C++ mã hóa thêm thông tin kiểu tham số, kiểu trả về, `namespace`, `class` và quy ước gọi hàm trực tiếp vào tên ký hiệu (*symbol*) trong file đối tượng (`.obj`) nhằm hỗ trợ nạp chồng hàm (*function overloading*). Khi liên kết mã C++ với mã hợp ngữ ([[Microsoft Macro Assembler (MASM)|MASM]]) hoặc xuất hàm C từ DLL ([[DLL Export Mechanisms]]), lập trình viên phải dùng **`extern "C"`** để tắt Name Mangling, tránh lỗi liên kết `LNK2019` hoặc sai lệch tên trong bảng EAT.

---

## 1. Ví dụ biến đổi tên ký hiệu trong C++

| Khai báo trong mã nguồn | Ký hiệu chuẩn C (không mangle) | Ký hiệu bị Mangle trong C++ (Itanium / MSVC) |
| :--- | :--- | :--- |
| `VOID HellsGate(WORD)` | `HellsGate` | `_Z9HellsGatet` (GCC/Clang) / `?HellsGate@@YAXG@Z` (MSVC) |
| `NTSTATUS HellDescent(...)` | `HellDescent` | `_Z11HellDescentz` (GCC/Clang) / `?HellDescent@@YAJZZ` (MSVC) |

### Vì sao Name Mangling gây lỗi khi liên kết với Assembly?
Trình hợp dịch [[Microsoft Macro Assembler (MASM)|MASM (`ml64.exe`)]] không có khái niệm về nạp chồng hàm của C++. Khi file `.asm` định nghĩa `HellsGate PROC`, file `.obj` sinh ra xuất đúng tên `HellsGate`. Nếu file `.cpp` không gắn `extern "C"`, trình biên dịch C++ sẽ tìm `?HellsGate@@YAXG@Z` và gây lỗi liên kết kinh điển **`LNK2019: unresolved external symbol`**.

---

## 2. Vô hiệu hóa Name Mangling bằng `extern "C"`

```cpp
// Liên kết với thủ tục viết bằng MASM trong Hell's Gate
extern "C" VOID HellsGate(WORD wSystemCall);
extern "C" NTSTATUS HellDescent(...);

// Hoặc xuất hàm chuẩn C trong Proxy DLL
extern "C" __declspec(dllexport) HRESULT WINAPI DWriteCreateFactory(...);
```

> [!info] Khác biệt dấu gạch dưới (`_`) giữa x64 và x86
> Trên Windows 32-bit (x86) cũ, chuẩn liên kết C (`__cdecl`) tự thêm dấu gạch dưới đầu tên (`_HellsGate`). Trên **Windows 64-bit (x64)**, [[Windows x64 Calling Convention|x64 ABI]] đã bỏ dấu gạch dưới này nên tên khai báo `extern "C"` khớp nguyên văn với tên `PROC` trong MASM.

> [!tip] Ảnh hưởng trực tiếp tới DLL Export
> Nếu chỉ gắn `__declspec(dllexport)` cho một hàm C++ mà thiếu `extern "C"` (hoặc không dùng [[Module-Definition (.def) Files|tệp `.def`]]), trình biên dịch ghi tên đã bị mangle (vd: `?DWriteCreateFactory@@YAJ...`) vào [[Export Address Table (EAT)]], khiến ứng dụng chủ gọi tìm tên gốc bị lỗi ngay lập tức.

---

## Liên kết liên quan
- [[Microsoft Macro Assembler (MASM)]]
- [[DLL Export Mechanisms]]
- [[Module-Definition (.def) Files]]
- [[Hell's Gate]]
- [[DLL Sideloading and DLL Proxying]]
- [[Windows x64 Calling Convention]]

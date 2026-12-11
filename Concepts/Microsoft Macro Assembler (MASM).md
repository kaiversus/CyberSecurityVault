---
title: "Microsoft Macro Assembler (MASM)"
aliases:
  - MASM
  - ml64.exe
  - x64 Assembly Integration
tags:
  - cyber-security
  - systems-programming
  - assembly
  - compilers
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Name Mangling - Symbol Decoration]]"
  - "[[Hell's Gate]]"
  - "[[Direct Syscalls - Indirect Syscalls]]"
  - "[[Windows x64 Syscall ABI]]"
---

# Microsoft Macro Assembler (MASM)

> [!abstract] Định nghĩa
> **Microsoft Macro Assembler (MASM)** (`ml64.exe` cho x64) là trình hợp dịch chính thức của Microsoft tích hợp trong Visual Studio. Vì trình biên dịch MSVC **cấm hoàn toàn inline assembly (`__asm { ... }`) trên mục tiêu x64**, mọi đoạn mã hệ thống cần phát trực tiếp các lệnh CPU đặc thù không có compiler intrinsic — điển hình nhất là lệnh `syscall` trong [[Hell's Gate]] và [[Direct Syscalls - Indirect Syscalls]] — bắt buộc phải đặt trong tệp `.asm` riêng và hợp dịch bằng MASM.

---

## 1. Các chỉ thị (Directives) MASM cốt lõi trong Syscall Stub

- **`.data`**: Khai báo vùng dữ liệu toàn cục có thể ghi (nằm trong section `.data` của file PE, ví dụ `wSystemCall DWORD 0h`).
- **`.code`**: Đánh dấu vùng chứa mã lệnh thực thi (nằm trong section `.text`).
- **`<Name> PROC` / `<Name> ENDP`**: Định nghĩa một thủ tục (*procedure*) có tên ký hiệu hiển thị với trình liên kết (liên kết với C++ bằng [[Name Mangling - Symbol Decoration|`extern "C"`]]).
- **`end`**: Đánh dấu kết thúc đơn vị biên dịch hợp ngữ.

---

## 2. Cấu hình quy trình Build MASM (x64) trong Visual Studio

1. Bật **MASM Build Customizations:** *Project -> Build Dependencies -> Build Customizations -> chọn `masm (.targets, .props)`*.
2. Đặt thuộc tính **Item Type** của file `.asm` thành **Microsoft Macro Assembler** (nếu để mặc định *C/C++ Compiler*, quá trình build sẽ lỗi cú pháp hoặc thiếu symbol).
3. Biên dịch đúng cho kiến trúc **x64** (kiến trúc x86 dùng bộ thanh ghi `EAX`/`EDX`, `FS:[0x30]` và `sysenter`/`int 2Eh` hoàn toàn khác).

---

## 3. Các mẫu viết mã hệ thống C++ hiện đại đi kèm MASM

Khi tích hợp mã hệ thống Windows Internals viết bằng C cổ điển sang C++ hiện đại (không sinh thêm chi phí thực thi *zero runtime overhead*):

| Cú pháp C cổ điển | C++ hiện đại tương đương | Lý do kỹ thuật |
| :--- | :--- | :--- |
| `(PIMAGE_DOS_HEADER)pBase` | `reinterpret_cast<PIMAGE_DOS_HEADER>(pBase)` | Làm nổi bật phép ép kiểu con trỏ cấp thấp khi kiểm toán mã. |
| `#define HASH 0xf5bd...` | `constexpr DWORD64 HASH = 0xf5bd...;` | Kiểm tra kiểu dữ liệu chặt chẽ, vẫn là hằng số biên dịch thuần túy. |
| `typedef NTSTATUS (NTAPI *fn)(...);` | `using fn = NTSTATUS(NTAPI*)(...);` | Định nghĩa con trỏ hàm đọc thuận từ trái sang phải. |
| `typedef struct _X { ... } X;` | `struct X { ... };` | Tên `struct` tự động nằm trong không gian tên kiểu. |
| `NULL` | `nullptr` | Hằng con trỏ rỗng `std::nullptr_t`, tránh nhập nhằng với số `0`. |
| Callback luồng tĩnh riêng | Lambda không capture `[](LPVOID) -> DWORD { ... }` | Tự động chuyển đổi sang con trỏ hàm C chuẩn (`LPTHREAD_START_ROUTINE`). |

---

## Liên kết liên quan
- [[Name Mangling - Symbol Decoration]]
- [[Hell's Gate]]
- [[Direct Syscalls - Indirect Syscalls]]
- [[Windows x64 Syscall ABI]]

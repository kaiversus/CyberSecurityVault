---
title: "Thread Environment Block (TEB)"
aliases:
  - TEB
  - Thread Information Block
  - TIB
  - GS Register
tags:
  - cyber-security
  - windows-internals
  - memory-structures
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Process Environment Block (PEB)]]"
  - "[[Vectored Exception Handling (VEH)]]"
  - "[[Hell's Gate]]"
---

# Thread Environment Block (TEB)

> [!abstract] Định nghĩa
> **Thread Environment Block (TEB)** (phần đầu còn gọi là *Thread Information Block — TIB*) là cấu trúc dữ liệu hệ thống ở user-mode được Windows cấp phát **riêng biệt cho từng luồng (*per-thread*)**. TEB lưu trữ trạng thái cục bộ của luồng hiện tại — bao gồm giới hạn ngăn xếp (*stack base/limit*), chuỗi xử lý ngoại lệ SEH, mã lỗi `LastErrorValue`, vùng nhớ cục bộ luồng (TLS) và con trỏ dẫn sang [[Process Environment Block (PEB)|PEB]] dùng chung của toàn tiến trình.

---

## 1. Truy cập TEB và PEB qua thanh ghi đoạn (Segment Register)

Để truy cập dữ liệu cục bộ của luồng chỉ trong một lệnh CPU duy nhất mà không cần chuyển ngữ cảnh vào kernel, Windows gán một thanh ghi đoạn phần cứng trỏ thẳng tới TEB của luồng đang chạy:

| Kiến trúc | Thanh ghi đoạn | Offset tới TEB (tự trỏ `NtTib.Self`) | Offset tới con trỏ PEB (`ProcessEnvironmentBlock`) | Compiler Intrinsic (MSVC) |
| :--- | :---: | :---: | :---: | :--- |
| **x64 (`_WIN64`)** | `GS` | `GS:[0x30]` | `GS:[0x60]` | `__readgsqword(0x30)` (TEB) / `__readgsqword(0x60)` (PEB) |
| **x86 (32-bit)** | `FS` | `FS:[0x18]` | `FS:[0x30]` | `__readfsdword(0x18)` (TEB) / `__readfsdword(0x30)` (PEB) |

> [!warning] Lưu ý phân biệt Offset `0x30` và `0x60` trên x64
> Trên Windows x64, `GS:[0x30]` trả về địa chỉ tuyến tính của chính cấu trúc **`TEB`**, còn `GS:[0x60]` trả về trực tiếp con trỏ tới **`PEB`** (`TEB->ProcessEnvironmentBlock`). Một số mã mẫu lịch sử (bao gồm bản C gốc của [[Hell's Gate]]) đặt tên hàm là `RtlGetThreadEnvironmentBlock()` nhưng đọc offset `0x60` — khi lập trình thực tế luôn phải đối chiếu chính xác offset (`0x30` cho `PTEB`, `0x60` cho `PPEB`) để tránh truy cập lệch bộ nhớ.

---

## 2. Các trường trọng yếu trong TEB

- **`NtTib` (`NT_TIB`, offset `0x00`):** Chứa `ExceptionList` (đầu chuỗi SEH trên x86), `StackBase`, `StackLimit`, và `Self` (con trỏ tự trỏ về TEB).
- **`ClientId`:** Chứa `UniqueProcess` (PID) và `UniqueThread` (TID) của luồng đang chạy.
- **`ProcessEnvironmentBlock`:** Con trỏ trỏ sang [[Process Environment Block (PEB)|PEB]] của tiến trình sở hữu luồng.
- **`LastErrorValue`:** Giá trị trả về khi ứng dụng gọi `GetLastError()`.
- **`ThreadLocalStoragePointer`:** Bảng dữ liệu riêng cho từng luồng (TLS).

---

## Liên kết liên quan
- [[Process Environment Block (PEB)]]
- [[Vectored Exception Handling (VEH)]]
- [[Hell's Gate]]

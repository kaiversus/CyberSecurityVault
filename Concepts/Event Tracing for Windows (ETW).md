---
title: "Event Tracing for Windows (ETW)"
aliases:
  - ETW
  - ETW-TI
  - ETW Threat Intelligence
  - EtwEventWrite
  - NtTraceEvent
  - NtTraceControl
tags:
  - cyber-security
  - windows-internals
  - edr-telemetry
  - concept-note
type: concept
created: 2026-12-10
related:
  - "[[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]"
  - "[[Antimalware Scan Interface (AMSI)]]"
  - "[[NTDLL Unhooking]]"
  - "[[Direct Syscalls - Indirect Syscalls]]"
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
---

# Event Tracing for Windows (ETW)

> [!abstract] Định nghĩa
> **Event Tracing for Windows (ETW)** là khung ghi nhật ký sự kiện hiệu năng cao ở mức hệ điều hành được tích hợp sâu trong cả User Mode lẫn Kernel Mode của Windows. Trong an ninh điểm cuối, ETW vừa là nguồn telemetry giàu chi tiết của các runtime như **.NET CLR** (ghi lại mọi assembly nạp trong bộ nhớ), vừa là trục cảm biến tầng nhân (**ETW Threat Intelligence — ETW-TI**) giúp EDR quan sát hành vi bộ nhớ nhạy cảm mà không thể bị vô hiệu hóa từ Ring 3.

---

## 1. Phân tầng User-Mode ETW và Kernel-Mode ETW-TI

| Đặc điểm | User-Mode ETW (Ring 3) | Kernel-Mode ETW-TI (Ring 0) |
| :--- | :--- | :--- |
| **Nguồn phát sự kiện** | Thư viện và runtime trong tiến trình (vd: `clr.dll` phát sự kiện `Microsoft-Windows-DotNETRuntime`, PowerShell, RPC). | Chính nhân Windows (`ntoskrnl.exe`) phát sự kiện trực tiếp từ các dịch vụ nhân (`ALLOCVM`, `PROTECTVM`, `READVM`, `WRITEVM`...). |
| **API chốt chặn** | `ntdll!EtwEventWrite` / `EtwEventWriteFull` → `ntdll!NtTraceEvent`, và **`ntdll!NtTraceControl`** (quản lý phiên truy vết / trạng thái provider). | Hoàn toàn trong Ring 0; chỉ tiến trình bảo vệ đặc biệt (**Protected Process Light — PPL `AntiMalware`**) mới được đăng ký đọc. |
| **Khả năng bị can thiệp từ Ring 3** | **Có thể bị làm mù** bằng memory patching hoặc [[Patchless AMSI and ETW Bypass via Hardware Breakpoints\|Hardware Breakpoints + VEH]] (vd: chặn `NtTraceControl` trong Kazuar v3). | **Miễn nhiễm hoàn toàn** với mọi kỹ thuật User Mode (kể cả [[NTDLL Unhooking]], [[Direct Syscalls - Indirect Syscalls\|Direct Syscalls]] hay Patchless HWBP). |

---

## 2. Vai trò trong giám sát .NET và phát hiện Evasion

1. **Giám sát nạp mã .NET phản chiếu:** Provider `Microsoft-Windows-DotNETRuntime` ghi nhận mọi sự kiện `AssemblyLoad`, `MethodLoad` và JIT compilation — giúp phát hiện mã .NET giải mã và nạp từ `byte[]` trong RAM. Đó là lý do [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]] đặt breakpoint phần cứng lên `NtTraceControl` ngay trước khi giải mã 3 module Kazuar v3.
2. **Tuyến phòng vệ cuối của EDR hiện đại (ETW-TI):** Mọi thao tác đổi quyền trang nhớ trên `ntdll.dll` (trong [[NTDLL Unhooking]]) hay trên `kernelbase.dll` (trong [[LoadLibrary Control Flow Redirection]]) đều đi vào `ntoskrnl.exe` và phát sinh sự kiện `PROTECTVM` của ETW-TI bất kể tầng User Mode có bị làm mù hay không.

---

## Liên kết liên quan
- [[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]
- [[Antimalware Scan Interface (AMSI)]]
- [[NTDLL Unhooking]]
- [[Direct Syscalls - Indirect Syscalls]]
- [[LoadLibrary Control Flow Redirection]]
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]

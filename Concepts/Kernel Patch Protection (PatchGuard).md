---
title: "Kernel Patch Protection (PatchGuard)"
aliases:
  - PatchGuard
  - KPP
  - Kernel Patch Protection
tags:
  - cyber-security
  - windows-internals
  - os-architecture
  - edr-telemetry
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Inline Hooking - User-Mode API Hooking]]"
  - "[[Windows System Calls (Syscalls)]]"
  - "[[NTDLL Unhooking]]"
  - "[[Event Tracing for Windows (ETW)]]"
---

# Kernel Patch Protection (PatchGuard / KPP)

> [!abstract] Định nghĩa
> **Kernel Patch Protection (KPP)** — thường gọi là **PatchGuard** — là cơ chế bảo vệ toàn vẹn nhân tích hợp sẵn trên mọi phiên bản **Windows 64-bit (x64)** nhằm ngăn chặn cả mã độc (rootkit) lẫn phần mềm bên thứ ba chỉnh sửa mã và cấu trúc lõi của nhân Windows (`ntoskrnl.exe`). Chính PatchGuard đã chấm dứt kỷ nguyên SSDT kernel hooking của các phần mềm bảo mật thời Windows 32-bit và định hình nên **kiến trúc EDR lai (*Hybrid EDR*)** ngày nay.

---

## 1. Các thành phần nhân được PatchGuard bảo vệ

PatchGuard kiểm tra định kỳ các cấu trúc và vùng mã nhân trọng yếu:
- Bảng điều phối dịch vụ hệ thống **SSDT** (`KeServiceDescriptorTable`; xem [[Windows System Calls (Syscalls)]]).
- Bảng mô tả toàn cục và ngắt **GDT**, **IDT**.
- Các thanh ghi điều khiển đặc biệt **MSR** (như `IA32_LSTAR` trỏ tới `KiSystemCall64`).
- Vùng mã của nhân **`ntoskrnl.exe`**, **`hal.dll`** và các bảng hàm hệ thống lõi.

Nếu phát hiện bất kỳ sửa đổi trái phép nào, Windows lập tức kích hoạt màn hình xanh (**BSOD / bugcheck `0x109: CRITICAL_STRUCTURE_CORRUPTION`**) để ngăn chiếm quyền Ring 0 và đảm bảo ổn định hệ thống.

---

## 2. Tác động trực tiếp lên kiến trúc EDR hiện đại (Hybrid EDR)

Do không thể vá trực tiếp SSDT trong Ring 0 như thời Windows 32-bit (và việc kiểm tra quá sâu trong nhân cũng gây suy giảm hiệu năng hoặc sập hệ thống), các nền tảng EDR hiện đại kết hợp hai tầng cảm biến:
1. **Tầng nhân chính thức (Ring 0):** Đăng ký các giao diện được Microsoft hỗ trợ (`PsSetLoadImageNotifyRoutine`, `PsSetCreateProcessNotifyRoutine`, `PsSetCreateThreadNotifyRoutine`, `ObRegisterCallbacks`, Minifilters và [[Event Tracing for Windows (ETW)|ETW-TI]]).
2. **Tầng người dùng (Ring 3):** Tiêm DLL giám sát vào từng tiến trình mới tạo để đặt [[Inline Hooking - User-Mode API Hooking|user-mode inline hook]] lên các hàm `Nt*` nhạy cảm trong `ntdll.dll` (`NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtCreateThreadEx`...), quan sát tham số, dump bộ nhớ và đọc call stack ngay trước khi `syscall` chạy.

---

## Liên kết liên quan
- [[Inline Hooking - User-Mode API Hooking]]
- [[Windows System Calls (Syscalls)]]
- [[NTDLL Unhooking]]
- [[Event Tracing for Windows (ETW)]]

---
title: "Windows System Calls (Syscalls)"
aliases:
  - System Call
  - Syscall
  - System Service Number
  - SSN
  - SSDT
  - KiSystemCall64
  - 0xB8D18B4C
tags:
  - cyber-security
  - windows-internals
  - syscalls
  - os-architecture
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Direct Syscalls - Indirect Syscalls]]"
  - "[[Windows x64 Syscall ABI]]"
  - "[[Windows Native API]]"
  - "[[Inline Hooking - User-Mode API Hooking]]"
  - "[[Kernel Patch Protection (PatchGuard)]]"
  - "[[Hell's Gate]]"
  - "[[NTDLL Unhooking]]"
---

# Windows System Calls (Syscalls), SSN và SSDT

> [!abstract] Định nghĩa
> **System Call (syscall)** là cơ chế chuyển đổi đặc quyền có kiểm soát cho phép chương trình chạy ở **User Mode (Ring 3)** yêu cầu dịch vụ hệ điều hành (cấp phát bộ nhớ, mở tệp, tạo luồng) từ **Windows Kernel (Ring 0)**. Mỗi dịch vụ nhân được định danh bằng một chỉ số nguyên gọi là **System Service Number (SSN)** dùng để tra cứu địa chỉ hàm xử lý trong bảng điều phối nhân **SSDT** (`KeServiceDescriptorTable`).

---

## 1. Vòng đặc quyền và chuỗi gọi phân tầng Windows API

```mermaid
flowchart LR
    App["Mã ứng dụng"] --> Win32["Win32 Subsystem DLL<br/>(kernel32.dll / kernelbase.dll)<br/>vd: VirtualAlloc()"]
    Win32 --> Native["Native API Wrapper<br/>(ntdll.dll)<br/>vd: NtAllocateVirtualMemory()"]
    Native -- "Lệnh syscall<br/>(EAX = SSN)" --> Kernel["Windows Kernel<br/>(ntoskrnl.exe)<br/>KiSystemCall64 -> SSDT"]
```

1. **Ring 3 (User Mode):** Chạy ứng dụng và DLL người dùng trong không gian địa chỉ ảo tách biệt.
2. **Ring 0 (Kernel Mode):** Chạy `ntoskrnl.exe`, HAL và driver thiết bị với toàn quyền phần cứng/bộ nhớ.
3. Khi CPU thực thi `syscall`, phần cứng chuyển sang Ring 0, trao quyền cho `nt!KiSystemCall64` (định vị qua `IA32_LSTAR` MSR), đọc **SSN** từ thanh ghi `EAX`, tra địa chỉ hàm trong **SSDT** và trả về `NTSTATUS` qua lệnh `sysret`.

---

## 2. Giải phẫu stub `ntdll.dll` sạch trên x64 và chữ ký `0xB8D18B4C`

Mỗi hàm `Nt*` trong `ntdll.dll` dài khoảng 20–32 byte với phần mở đầu (*prologue*) đồng nhất:

```nasm
NtAllocateVirtualMemory:
    4C 8B D1            mov r10, rcx                  ; Bảo toàn tham số 1 (xem Windows x64 Syscall ABI)
    B8 18 00 00 00      mov eax, 18h                  ; Nạp SSN (0x0018 trên Windows 10 21H2)
    F6 04 25 ... 01     test byte ptr [7FFE0308h], 1  ; Kiểm tra KUSER_SHARED_DATA
    75 03               jne short legacy_int2e
    0F 05               syscall                       ; Ring 3 -> Ring 0
    C3                  ret
legacy_int2e:
    CD 2E               int 2Eh
    C3                  ret
```

> [!info] Tính biến động của SSN theo bản build Windows
> Microsoft không cam kết giữ cố định SSN giữa các phiên bản Windows. Chỉ cần thêm/bớt dịch vụ trong SSDT là SSN dịch chuyển — lý do ra đời các kỹ thuật phân giải SSN động như [[Hell's Gate]].

### Kiểm tra tính toàn vẹn đầu stub (`0xB8D18B4C`)
Bốn byte đầu `4C 8B D1 B8` ở thứ tự little-endian tương ứng hằng số **`0xB8D18B4C`**, dùng để kiểm tra nhanh một stub `Nt*` đang sạch hay đã bị [[Inline Hooking - User-Mode API Hooking|inline hook]] (`0xE9`):

```cpp
constexpr DWORD UNHOOKED_STUB_SIGNATURE = 0xB8D18B4C; // 4C 8B D1 B8

bool IsStubUnhooked(PVOID pFunctionAddress) {
    return (*reinterpret_cast<PDWORD>(pFunctionAddress) == UNHOOKED_STUB_SIGNATURE);
}
```

---

## Liên kết liên quan
- [[Direct Syscalls - Indirect Syscalls]]
- [[Windows x64 Syscall ABI]]
- [[Windows Native API]]
- [[Inline Hooking - User-Mode API Hooking]]
- [[Kernel Patch Protection (PatchGuard)]]
- [[Hell's Gate]]
- [[NTDLL Unhooking]]

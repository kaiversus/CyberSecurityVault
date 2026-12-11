---
title: "Direct Syscalls / Indirect Syscalls"
aliases:
  - Direct Syscall
  - Direct Syscalls
  - Indirect Syscall
  - Indirect Syscalls
  - ProcessInstrumentationCallback
tags:
  - cyber-security
  - windows-internals
  - syscalls
  - edr-telemetry
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Windows System Calls (Syscalls)]]"
  - "[[Windows x64 Syscall ABI]]"
  - "[[Microsoft Macro Assembler (MASM)]]"
  - "[[Inline Hooking - User-Mode API Hooking]]"
  - "[[Event Tracing for Windows (ETW)]]"
  - "[[Hell's Gate]]"
  - "[[NTDLL Unhooking]]"
---

# Direct Syscalls / Indirect Syscalls

> [!abstract] Định nghĩa
> **Direct Syscall** và **Indirect Syscall** là hai biến thể kỹ thuật bỏ qua phần mở đầu (*prologue*) bị gắn [[Inline Hooking - User-Mode API Hooking|user-mode inline hook]] của các stub `Nt*` trong `ntdll.dll`. **Direct Syscall** tự thực thi lệnh CPU `syscall` ngay trong mã hợp ngữ của caller (vd: [[Hell's Gate]]), còn **Indirect Syscall** chuẩn bị `R10`/`EAX` cục bộ rồi nhảy (`jmp`) tới cặp lệnh `syscall; ret` (`0F 05 C3`) vốn nằm nguyên vẹn phía sau prologue trong `ntdll.dll`.

---

## 1. So sánh luồng thực thi Standard, Direct và Indirect Syscall

```mermaid
flowchart TD
    subgraph Standard ["1. Luồng gọi API chuẩn"]
        S1["Ứng dụng gọi NtProtectVirtualMemory()"] --> S2["Prologue của stub trong ntdll.dll"]
        S2 --> S3["EDR Inline Hook (JMP -> Hàm kiểm tra)"]
        S3 --> S4["Trampoline -> syscall trong ntdll.dll"]
        S4 --> S5["Windows Kernel (Ring 0)"]
    end

    subgraph Direct ["2. Luồng Direct Syscall"]
        D1["Phân giải SSN (vd: Hell's Gate)"] --> D2["Stub Assembly tự viết<br/>(mov r10, rcx; mov eax, SSN; syscall)"]
        D2 --> D3["Windows Kernel (Ring 0)<br/>(Địa chỉ trả về nằm ngoài ntdll.dll)"]
    end

    subgraph Indirect ["3. Luồng Indirect Syscall"]
        I1["Phân giải SSN + địa chỉ lệnh syscall trong ntdll.dll"] --> I2["Stub Assembly tự viết<br/>(mov r10, rcx; mov eax, SSN; jmp ntdll_syscall)"]
        I2 --> I3["Thực thi syscall; ret bên trong ntdll.dll<br/>(Nhảy qua phần prologue bị hook)"]
        I3 --> I4["Windows Kernel (Ring 0)<br/>(Địa chỉ trả về nằm trong ntdll.dll)"]
    end
```

### Stub MASM minh họa Indirect Syscall
```nasm
.data
    dwSsn           DWORD 0h
    qSyscallAddr    QWORD 0h      ; Địa chỉ cặp lệnh 'syscall; ret' (0F 05 C3) trong ntdll.dll

.code
IndirectSyscallStub PROC
    mov r10, rcx                  ; Bảo toàn tham số 1 theo Windows x64 Syscall ABI
    mov eax, dwSsn                ; Nạp SSN vào EAX
    jmp qword ptr [qSyscallAddr]  ; Nhảy thẳng tới 'syscall; ret' trong ntdll.dll
IndirectSyscallStub ENDP
end
```

| Tiêu chí kiến trúc | Standard Native Call | Direct Syscall | Indirect Syscall |
| :--- | :--- | :--- | :--- |
| **Chạy qua prologue của `ntdll.dll`** | Có (kích hoạt hook) | Không | Không (nhảy qua prologue) |
| **Vị trí lệnh `syscall` thực thi** | Trong `ntdll.dll` | Trong `.text` / RAM riêng của caller | Trong `ntdll.dll` |
| **Địa chỉ trả về tức thời (`RIP`)** | Trong `ntdll.dll` | Ngoài `ntdll.dll` *(bất thường rõ)* | Trong `ntdll.dll` |
| **Sửa đổi vùng nhớ `ntdll.dll`** | Không | Không | Không *(khác [[NTDLL Unhooking]])* |
| **Vượt qua Kernel Callbacks / ETW-TI** | Không | Không | Không |

---

## 2. Góc nhìn phát hiện và Telemetry phòng thủ

- **Kernel Callbacks & [[Event Tracing for Windows (ETW)|ETW-TI]]:** Cả Direct lẫn Indirect Syscalls đều **không thể vượt qua** tầng nhân (`ObRegisterCallbacks`, `PsSetCreateThreadNotifyRoutine`, ETW-TI `ALLOCVM`/`PROTECTVM`).
- **Call-Origin & `ProcessInstrumentationCallback`:** Direct Syscall bị bắt ngay vì `RIP` trả về nằm ngoài `ntdll.dll`/`win32u.dll`.
- **Kernel Call-Stack Unwinding:** Indirect Syscall vẫn lộ khi nhân duyệt toàn bộ khung gọi (*stack walk*) phía trên `ntdll.dll` (phát hiện khung gọi từ vùng nhớ private không gắn file PE hoặc SSN không khớp với hàm chứa lệnh `syscall` vừa chạy).

---

## Liên kết liên quan
- [[Windows System Calls (Syscalls)]]
- [[Windows x64 Syscall ABI]]
- [[Microsoft Macro Assembler (MASM)]]
- [[Inline Hooking - User-Mode API Hooking]]
- [[Event Tracing for Windows (ETW)]]
- [[Hell's Gate]]
- [[NTDLL Unhooking]]

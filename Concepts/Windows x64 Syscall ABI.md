---
title: "Windows x64 Syscall ABI"
aliases:
  - Syscall ABI
  - mov r10, rcx
  - x64 Syscall ABI
tags:
  - cyber-security
  - windows-internals
  - assembly
  - computer-architecture
  - syscalls
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Windows x64 Calling Convention]]"
  - "[[Windows System Calls (Syscalls)]]"
  - "[[Direct Syscalls - Indirect Syscalls]]"
  - "[[Microsoft Macro Assembler (MASM)]]"
  - "[[Hell's Gate]]"
---

# Windows x64 Syscall ABI

> [!abstract] Định nghĩa
> **Windows x64 Syscall ABI** là quy ước bố trí thanh ghi bắt buộc giữa User Mode và nhân `nt!KiSystemCall64` khi thực thi lệnh CPU `syscall`. Điểm khác biệt cốt lõi so với [[Windows x64 Calling Convention]] thông thường là việc phần cứng CPU tự ghi đè `RCX` bằng địa chỉ trả về `RIP`, buộc mọi stub `Nt*` phải mở đầu bằng lệnh **`mov r10, rcx`** để bảo toàn tham số thứ nhất.

---

## 1. Vì sao lệnh `syscall` bắt buộc phải có `mov r10, rcx`?

Khi CPU x86-64 chạy lệnh **`syscall`** để chuyển từ Ring 3 sang Ring 0, phần cứng tự thực hiện nguyên tử các thao tác sau trước khi mã kernel kịp chạy:
1. Lưu địa chỉ lệnh kế tiếp ở user-mode (**`RIP`** sau `syscall`) vào thanh ghi **`RCX`**.
2. Lưu thanh ghi cờ trạng thái (**`RFLAGS`**) vào thanh ghi **`R11`**.
3. Nạp `RIP` từ thanh ghi điều khiển `IA32_LSTAR` MSR (`nt!KiSystemCall64`) và chuyển sang Ring 0.

Vì phần cứng ghi đè không điều kiện lên `RCX`, tham số thứ 1 do C/C++ đặt trong `RCX` sẽ bị phá hủy ngay lập tức nếu chạy thẳng `syscall`. Windows Kernel Syscall ABI giải quyết bằng cách chỉ định thanh ghi **`R10`** (thanh ghi volatile không dùng truyền tham số trong calling convention thường) giữ tham số thứ 1:

```nasm
HellDescent PROC
    mov r10, rcx            ; Sao lưu tham số 1 trước khi phần cứng ghi đè RCX
    mov eax, wSystemCall    ; Nạp System Service Number (SSN) vào EAX
    syscall                 ; Phần cứng lưu RIP -> RCX, RFLAGS -> R11, nhảy vào Ring 0
    ret                     ; Kernel trả mã NTSTATUS trong RAX
HellDescent ENDP
```

---

## 2. Hợp đồng thanh ghi khi vào `KiSystemCall64`

| Thanh ghi / Stack | Vai trò trong Windows x64 Syscall ABI |
| :--- | :--- |
| **`EAX`** | System Service Number (SSN) — chỉ số dịch vụ trong SSDT |
| **`R10`** | Tham số thứ 1 của lời gọi hệ thống (sao từ `RCX`) |
| **`RDX`, `R8`, `R9`** | Tham số thứ 2, 3, 4 (giữ nguyên) |
| **`[RSP + 0x28]+`** | Tham số thứ 5 trở đi (kernel đọc từ stack user-mode) |
| **`RCX` / `R11`** | Bị phần cứng ghi đè bởi `RIP` trả về và `RFLAGS` |
| **`RAX`** | Giá trị trả về `NTSTATUS` khi `sysret` quay lại Ring 3 |

---

## Liên kết liên quan
- [[Windows x64 Calling Convention]]
- [[Windows System Calls (Syscalls)]]
- [[Direct Syscalls - Indirect Syscalls]]
- [[Microsoft Macro Assembler (MASM)]]
- [[Hell's Gate]]

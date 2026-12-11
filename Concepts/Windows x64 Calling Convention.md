---
title: "Windows x64 Calling Convention"
aliases:
  - x64 Calling Convention
  - Windows x64 ABI
  - Microsoft x64 ABI
  - Shadow Space
  - Variadic Functions
tags:
  - cyber-security
  - windows-internals
  - assembly
  - computer-architecture
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Windows x64 Syscall ABI]]"
  - "[[Windows Native API]]"
  - "[[Name Mangling - Symbol Decoration]]"
  - "[[DLL Export Mechanisms]]"
  - "[[Antimalware Scan Interface (AMSI)]]"
  - "[[Hell's Gate]]"
  - "[[DLL Sideloading and DLL Proxying]]"
  - "[[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]"
---

# Windows x64 Calling Convention

> [!abstract] Định nghĩa
> **Microsoft x64 Calling Convention** là bản hợp đồng **Application Binary Interface (ABI)** thống nhất cho mọi lời gọi hàm user-mode trên Windows 64-bit — thay thế toàn bộ các chuẩn rải rác thời 32-bit (`__cdecl`, `__stdcall`, `__fastcall`) bằng một quy ước fastcall dựa trên thanh ghi duy nhất. Nắm chắc bố cục thanh ghi và stack của x64 Calling Convention là bắt buộc khi viết Manual Forwarding trong [[DLL Sideloading and DLL Proxying]], hàm variadic trong [[Hell's Gate]], hay truy xuất tham số thứ 6 của [[Antimalware Scan Interface (AMSI)|`AmsiScanBuffer`]] trong VEH.

---

## 1. Bảng phân bổ thanh ghi và ngăn xếp chuẩn Microsoft x64

| Vị trí tham số | Thanh ghi số nguyên / con trỏ | Thanh ghi dấu phẩy động | Ghi chú |
| :--- | :--- | :--- | :--- |
| **Tham số thứ 1** | `RCX` (`ECX` cho 32-bit) | `XMM0` | Vd: `ProcessHandle`, `amsiContext` |
| **Tham số thứ 2** | `RDX` | `XMM1` | Tham số thứ hai |
| **Tham số thứ 3** | `R8` | `XMM2` | Tham số thứ ba |
| **Tham số thứ 4** | `R9` | `XMM3` | Tham số thứ tư |
| **Tham số thứ 5 trở đi** | Stack (`[RSP + 0x28]`, `[RSP + 0x30]`...) | Stack | Đẩy từ phải sang trái, đặt phía trên *Shadow Space* 32 byte (`+0x08`..`+0x27`) |
| **Giá trị trả về** | `RAX` (`EAX` cho 32-bit) | `XMM0` | `NTSTATUS` hoặc `HRESULT` (`S_OK`) |

### Các quy tắc bắt buộc
- **Shadow Space (Home Space):** Caller luôn chừa **32 byte (`0x20`)** ngay phía trên địa chỉ trả về (`[RSP]`) cho callee lưu tạm `RCX`, `RDX`, `R8`, `R9` khi cần — kể cả với hàm có ít hơn 4 tham số.
- **Stack Alignment:** `RSP` phải **chia hết cho 16 byte** trước lệnh `CALL`.
- **Thanh ghi Volatile vs. Non-Volatile:**
  - *Volatile (caller-saved):* `RAX`, `RCX`, `RDX`, `R8`, `R9`, `R10`, `R11`.
  - *Non-volatile (callee-saved):* `RBX`, `RBP`, `RDI`, `RSI`, `RSP`, `R12`–`R15`.

---

## 2. Ứng dụng với hàm Variadic (`...`) trong `HellDescent`

Trong [[Hell's Gate]], chỉ một thủ tục `extern "C" NTSTATUS HellDescent(...);` gọi được mọi dịch vụ nhân dù số tham số từ 3 đến 11. Vì chuẩn x64 vẫn xếp các tham số số nguyên/con trỏ của hàm variadic vào đúng `RCX`, `RDX`, `R8`, `R9` và `[RSP + 0x28]+` và `HellDescent` không tự mở stack frame (`push`/`sub rsp`), bố cục stack do trình biên dịch dựng cho caller khớp tuyệt đối với yêu cầu của nhân Windows.

---

## Liên kết liên quan
- [[Windows x64 Syscall ABI]]
- [[Windows Native API]]
- [[Name Mangling - Symbol Decoration]]
- [[DLL Export Mechanisms]]
- [[Antimalware Scan Interface (AMSI)]]
- [[Hell's Gate]]
- [[DLL Sideloading and DLL Proxying]]
- [[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]

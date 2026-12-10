---
title: "Windows x64 Calling Convention and Syscall ABI"
aliases:
  - x64 Calling Convention
  - Windows x64 ABI
  - Syscall ABI
  - mov r10, rcx
  - NTSTATUS
tags:
  - cyber-security
  - windows-internals
  - assembly
  - computer-architecture
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Hell's Gate]]"
  - "[[Windows System Calls and Direct Syscalls]]"
  - "[[Name Mangling, extern C, and MASM Integration]]"
  - "[[Windows Native API and Virtual Memory Protections]]"
---

# Windows x64 Calling Convention và Syscall ABI

> [!abstract] Định nghĩa
> **Application Binary Interface (ABI)** là bản hợp đồng ở mức mã máy giữa các hàm đã biên dịch — quy định cách truyền tham số qua thanh ghi CPU hay ngăn xếp (*stack*), cách trả về kết quả, và những thanh ghi nào phải được bảo toàn sau lời gọi hàm. Trên Windows 64-bit, nắm rõ điểm khác biệt tinh tế giữa **quy ước gọi hàm người dùng chuẩn (Microsoft x64 Calling Convention)** và **giao diện gọi hệ thống phần cứng (`syscall` ABI)** là chìa khóa để hiểu vì sao mọi stub `Nt*` trong Windows đều mở đầu bằng lệnh `mov r10, rcx`.

---

## 1. Quy ước gọi hàm chuẩn Microsoft x64 (Calling Convention)

Khác với Windows x86 32-bit cũ (tồn tại nhiều chuẩn khác nhau như `__cdecl`, `__stdcall`, `__fastcall` — trong đó `NTAPI` ánh xạ sang `__stdcall`), Windows x64 thống nhất toàn bộ lời gọi hàm user-mode vào **một quy ước fastcall dựa trên thanh ghi duy nhất**:

| Vị trí tham số | Thanh ghi số nguyên / con trỏ | Thanh ghi dấu phẩy động | Ghi chú |
| :--- | :--- | :--- | :--- |
| **Tham số thứ 1** | `RCX` (`ECX` cho 32-bit) | `XMM0` | Ví dụ: `ProcessHandle` hoặc `wSystemCall` |
| **Tham số thứ 2** | `RDX` | `XMM1` | Tham số thứ hai |
| **Tham số thứ 3** | `R8` | `XMM2` | Tham số thứ ba |
| **Tham số thứ 4** | `R9` | `XMM3` | Tham số thứ tư |
| **Tham số thứ 5 trở đi** | Stack (`[RSP + 0x28]`, ...) | Stack | Đẩy từ phải sang trái, đặt phía trên vùng *Shadow Space* 32 byte |
| **Giá trị trả về** | `RAX` (`EAX` cho 32-bit) | `XMM0` | Với Native API, chứa mã trạng thái `NTSTATUS` 32-bit |

### Các quy tắc bổ sung của x64 ABI
- **Shadow Space (Home Space):** Hàm gọi (*caller*) luôn phải chừa sẵn **32 byte (`0x20`)** trên ngăn xếp ngay phía trên địa chỉ trả về (*return address*) để hàm được gọi (*callee*) có thể lưu tạm 4 thanh ghi `RCX`, `RDX`, `R8`, `R9` khi cần — kể cả khi hàm đó có ít hơn 4 tham số.
- **Stack Alignment (Căn chỉnh ngăn xếp):** Con trỏ đỉnh stack (`RSP`) phải **chia hết cho 16 byte** trước khi thực hiện lệnh `CALL`.
- **Thanh ghi Volatile vs. Non-Volatile:**
  - *Volatile (caller-saved — hàm bị gọi được phép ghi đè):* `RAX`, `RCX`, `RDX`, `R8`, `R9`, `R10`, `R11`.
  - *Non-volatile (callee-saved — hàm bị gọi phải giữ nguyên giá trị cũ trước khi `ret`):* `RBX`, `RBP`, `RDI`, `RSI`, `RSP`, `R12`–`R15`.

---

## 2. Vì sao lệnh `syscall` bắt buộc phải có `mov r10, rcx`?

Khi bộ vi xử lý x86-64 thực thi lệnh **`syscall`** để chuyển quyền từ Ring 3 (User Mode) sang Ring 0 (Kernel Mode), phần cứng CPU tự động thực hiện các thao tác nguyên tử sau *trước khi* một dòng mã kernel nào kịp chạy:

1. **Lưu địa chỉ lệnh kế tiếp ở user-mode (`RIP` sau `syscall`) vào thanh ghi `RCX`.**
2. **Lưu thanh ghi cờ trạng thái (`RFLAGS`) vào thanh ghi `R11`.**
3. Nạp `RIP` từ thanh ghi điều khiển đặc biệt `IA32_LSTAR` MSR (`nt!KiSystemCall64`) và chuyển CPU sang Ring 0.

Vì phần cứng **ghi đè không điều kiện lên `RCX`** bằng địa chỉ trả về, tham số thứ nhất mà mã C/C++ đặt trong `RCX` sẽ bị phá hủy ngay lập tức nếu thực thi thẳng `syscall`!

Để giải quyết xung đột phần cứng này, Windows Kernel Syscall ABI chỉ định thanh ghi **`R10`** (một thanh ghi volatile không bị dùng để truyền tham số trong calling convention thường) làm nơi chứa tham số thứ nhất:

```nasm
HellDescent PROC
    mov r10, rcx            ; Sao lưu tham số thứ 1 trước khi phần cứng ghi đè RCX
    mov eax, wSystemCall    ; Nạp System Service Number (SSN) vào EAX
    syscall                 ; Phần cứng lưu RIP -> RCX, RFLAGS -> R11, nhảy vào Ring 0
    ret                     ; Kernel trả mã NTSTATUS trong RAX; quay lại hàm C++ gọi nó
HellDescent ENDP
```

> [!info] Bố cục thanh ghi khi vào `KiSystemCall64`
> - **`EAX`**: System Service Number (SSN) — chỉ số chọn dịch vụ đích trong bảng SSDT.
> - **`R10`**: Tham số thứ 1 của lời gọi hệ thống (được chép từ `RCX`).
> - **`RDX`**, **`R8`**, **`R9`**: Tham số thứ 2, thứ 3 và thứ 4 (giữ nguyên).
> - **`[RSP + 0x28]` trở lên**: Tham số thứ 5 trở đi (kernel đọc trực tiếp từ khung stack user-mode).

---

## 3. Hàm Variadic (`...`) trong `HellDescent`

Trong [[Hell's Gate]], chỉ một thủ tục hợp ngữ `HellDescent` duy nhất được dùng để gọi *mọi* dịch vụ hệ thống, dù hàm đó cần 3 tham số (`NtWaitForSingleObject`), 5 tham số (`NtProtectVirtualMemory`), 6 tham số (`NtAllocateVirtualMemory`) hay 11 tham số (`NtCreateThreadEx`).

Để trình biên dịch C/C++ cho phép truyền số lượng tham số tùy ý mà không báo lỗi sai nguyên mẫu hàm (*signature mismatch*), `HellDescent` được khai báo là một **variadic function** (hàm có số tham số biến đổi):

```cpp
extern "C" NTSTATUS HellDescent(...);
```

Theo chuẩn Microsoft x64 ABI, các tham số số nguyên/con trỏ của hàm variadic vẫn được trình biên dịch xếp vào đúng các thanh ghi (`RCX`, `RDX`, `R8`, `R9`) và các ô stack phía trên Shadow Space giống hệt hàm cố định. Vì `HellDescent` không tạo khung stack riêng (không dùng `push` hay `sub rsp`), bố cục ngăn xếp mà trình biên dịch dựng cho người gọi khớp hoàn toàn với những gì nhân Windows mong đợi cho các tham số từ thứ 5 trở đi.

---

## 4. Giá trị trả về `NTSTATUS`

Mọi hàm [[Windows Native API and Virtual Memory Protections|Windows Native API]] đều trả về một số nguyên có dấu 32-bit thuộc kiểu **`NTSTATUS`** trong thanh ghi `EAX`/`RAX`:

- **`0x00000000` (`STATUS_SUCCESS`)**: Thao tác thành công.
- **`0x00000000` – `0x3FFFFFFF`**: Mã thành công / thông tin (*Success / Informational*).
- **`0x80000000` – `0xBFFFFFFF`**: Cảnh báo (*Warning*).
- **`0xC0000000` – `0xFFFFFFFF`**: Lỗi (*Error*, ví dụ `0xC0000005` = `STATUS_ACCESS_VIOLATION`).

Macro `NT_SUCCESS(status)` thực chất kiểm tra `((NTSTATUS)(status) >= 0)`, trả về `true` cho các mã thành công/thông tin và `false` cho các mã cảnh báo/lỗi.

---

## Liên kết liên quan
- [[Hell's Gate]]
- [[Windows System Calls and Direct Syscalls]]
- [[Name Mangling, extern C, and MASM Integration]]
- [[Windows Native API and Virtual Memory Protections]]

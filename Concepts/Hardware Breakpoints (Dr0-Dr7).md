---
title: "Hardware Breakpoints (Dr0-Dr7)"
aliases:
  - Hardware Breakpoint
  - HWBP
  - Debug Registers
  - Dr0-Dr7
  - EXCEPTION_SINGLE_STEP
  - Resume Flag
tags:
  - cyber-security
  - cpu-architecture
  - windows-internals
  - exception-handling
  - concept-note
type: concept
created: 2026-12-10
related:
  - "[[Vectored Exception Handling (VEH)]]"
  - "[[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]"
  - "[[Anti-Tampering]]"
  - "[[Inline Hooking - User-Mode API Hooking]]"
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
---

# Hardware Breakpoints (`Dr0`–`Dr7`)

> [!abstract] Định nghĩa
> **Hardware Breakpoints (HWBP)** là cơ chế điểm dừng tích hợp trực tiếp vào phần cứng CPU x86-64 thông qua bộ **8 thanh ghi gỡ lỗi (*Debug Registers* `Dr0`–`Dr7`)** riêng biệt cho từng luồng (*per-thread context*). Khác với *Software Breakpoint* (phải ghi đè opcode `0xCC` / `INT 3` lên bộ nhớ mã thực thi), Hardware Breakpoint cho phép CPU tự giám sát tối đa 4 địa chỉ ảo và phát sinh ngoại lệ **`EXCEPTION_SINGLE_STEP` (`0x80000004`)** khi lệnh tại địa chỉ đó sắp chạy mà **không sửa đổi bất kỳ byte nào trên trang nhớ `.text`**.

---

## 1. Cấu trúc bộ thanh ghi gỡ lỗi `Dr0`–`Dr7` trên x86-64

| Thanh ghi | Vai trò kiến trúc |
| :--- | :--- |
| **`Dr0`, `Dr1`, `Dr2`, `Dr3`** | Chứa tối đa **4 địa chỉ ảo tuyến tính** (*linear addresses*) cần CPU theo dõi đồng thời (vd: `Dr0 = &NtTraceControl`, `Dr1 = &AmsiScanBuffer`). |
| **`Dr4`, `Dr5`** | Dành riêng / bí danh cũ của `Dr6`, `Dr7`. |
| **`Dr6`** (*Debug Status Register*) | CPU tự bật các bit `B0`–`B3` (bit 0..3) để cho biết **thanh ghi `Dr` nào vừa khớp** khi phát sinh ngoại lệ. |
| **`Dr7`** (*Debug Control Register*) | Thanh ghi điều khiển bật/tắt cục bộ, loại sự kiện kích hoạt (*execute/write/read-write*) và độ dài vùng theo dõi cho từng `Dr0`–`Dr3`. |

### Các trường bit cốt lõi của `Dr7` cho Execution Breakpoint
- **Bit bật cục bộ (`L0`, `L1`, `L2`, `L3` ở vị trí bit `0`, `2`, `4`, `6`):**
  - Bật `Dr0`: `Dr7 |= (1ULL << 0)`
  - Bật `Dr1`: `Dr7 |= (1ULL << 2)`
- **Trường điều kiện `R/W` (2 bit cho mỗi `Dr` ở bit `16–17`, `20–21`, `24–25`, `28–29`):** Giá trị `00` = kích hoạt khi **thực thi lệnh** (*Break on Execution*).
- **Trường độ dài `LEN` (2 bit ở bit `18–19`, `22–23`, `26–27`, `30–31`):** Giá trị `00` (1 byte) là bắt buộc cho *Execution Breakpoint*.

---

## 2. So sánh Software Breakpoint (`0xCC`) và Hardware Breakpoint (`Dr0`–`Dr7`)

| Tiêu chí | Software Breakpoint (`INT 3` / `0xCC`) | Hardware Breakpoint (`Dr0`–`Dr7`) |
| :--- | :--- | :--- |
| **Ghi đè bộ nhớ `.text`** | **Có** (ghi `0xCC` vào byte đầu lệnh) | **Không** — toàn vẹn byte mã 100% |
| **Kích hoạt Copy-on-Write / `VirtualProtect`** | Có | **Không** |
| **Số lượng tối đa** | Không giới hạn | Tối đa **4 địa chỉ đồng thời** (`Dr0`–`Dr3`) |
| **Phạm vi tác động** | Toàn tiến trình | **Theo từng luồng** (*per-thread*) |
| **Mã ngoại lệ CPU phát sinh** | `EXCEPTION_BREAKPOINT` (`0x80000003`) | `EXCEPTION_SINGLE_STEP` (`0x80000004`) |

> [!warning] Lưu ý về Resume Flag (`RF` — bit 16 của `EFlags`)
> Nếu trình xử lý ngoại lệ muốn **cho lệnh tại đúng địa chỉ breakpoint tiếp tục thực thi**, phải bật bit **`RF`** (`Context->EFlags |= (1 << 16)`) để CPU bỏ qua điểm dừng một nhịp, tránh rơi vào vòng lặp ngoại lệ vô hạn. Ngược lại, nếu xử lý ngoại lệ thay đổi `RIP` sang địa chỉ khác (như nhảy thẳng tới địa chỉ trả về trong [[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]), luồng rời khỏi địa chỉ đặt breakpoint ngay lập tức.

---

## 3. Ứng dụng và Góc nhìn phòng thủ

- **Trong Reverse Engineering:** Vượt qua kiểm tra checksum `.text` của các mẫu có [[Anti-Tampering]] chống `0xCC`.
- **Trong kỹ thuật Evasion:** Kết hợp [[Vectored Exception Handling (VEH)]] + `NtContinue` để chặn [[Antimalware Scan Interface (AMSI)|AMSI]] và [[Event Tracing for Windows (ETW)|ETW]] không cần vá bộ nhớ.
- **Tín hiệu phát hiện (Blue Team):** Trong tiến trình không gắn debugger (như `hpbprndi.exe`, `dllhost.exe`), `Dr0`–`Dr3` và `Dr7` luôn bằng `0`. Kiểm tra `GetThreadContext(..., CONTEXT_DEBUG_REGISTERS)` phát hiện ngay bất kỳ luồng nào đang trỏ `Dr0`–`Dr3` vào `AmsiScanBuffer`, `EtwEventWrite` hay `NtTraceControl`.

---

## Liên kết liên quan
- [[Vectored Exception Handling (VEH)]]
- [[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]
- [[Anti-Tampering]]
- [[Inline Hooking - User-Mode API Hooking]]
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]

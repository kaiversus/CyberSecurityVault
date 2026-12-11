---
title: "Anti-Tampering"
aliases:
  - Anti-Tamper
  - Tamper Protection
  - Code Integrity Checks
  - Callback Obfuscation
  - Thread Suspension Anti-Analysis
tags:
  - cyber-security
  - reverse-engineering
  - windows-internals
  - evasion
  - edr-telemetry
  - concept-note
type: concept
created: 2026-12-10
related:
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
  - "[[LoadLibrary Control Flow Redirection]]"
  - "[[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]"
  - "[[Environmental Keying - Host-Binding]]"
  - "[[Inline Hooking - User-Mode API Hooking]]"
  - "[[NTDLL Unhooking]]"
---

# Anti-Tampering

> [!abstract] Định nghĩa
> **Anti-Tampering** (chống giả mạo / chống can thiệp mã) là tập hợp các cơ chế bảo vệ tính toàn vẹn của mã thực thi, cấu trúc bộ nhớ và trạng thái luồng nhằm phát hiện, cản trở hoặc vô hiệu hóa hành vi chỉnh sửa (*patching*), gỡ lỗi (*debugging*) hay can thiệp trái phép tại thời điểm chạy. Trong an ninh mạng, Anti-Tampering tồn tại ở **hai mặt đối xứng**: (1) **phía phần mềm & mã độc** chống dịch ngược và cô lập thực thi; và (2) **phía phòng thủ (EDR/AV)** bảo vệ tính toàn vẹn của các cảm biến trước các kỹ thuật vá bộ nhớ.

---

## 1. Hai góc nhìn đối xứng của Anti-Tampering

| Trục áp dụng | Chủ thể sử dụng | Mục tiêu cốt lõi | Cơ chế điển hình |
| :--- | :--- | :--- | :--- |
| **1. Software & Malware Self-Protection** | Nhà phát triển DRM/Anti-Cheat & tác giả mã độc (vd: Turla Kazuar) | Ngăn dịch ngược, ngăn đặt breakpoint `0xCC` hoặc vá nhánh nhảy, kéo dài thời gian phân tích. | Kiểm tra checksum `.text`, làm rối mã/callback, đóng băng luồng anh em, [[Environmental Keying - Host-Binding\|Host-Binding]]. |
| **2. Endpoint Security Tamper Protection** | Giải pháp EDR / AV / Windows Defender | Ngăn kẻ tấn công vô hiệu hóa cảm biến, gỡ [[Inline Hooking - User-Mode API Hooking\|inline hook]] hoặc vá `AmsiScanBuffer` / `EtwEventWrite`. | Protected Process Light (PPL), kiểm tra toàn vẹn hook định kỳ (*integrity heartbeats*), theo dõi Copy-on-Write (`QueryWorkingSetEx`), ETW-TI `PROTECTVM`. |

Chính sức ép từ **EDR Anti-Tampering** (phát hiện byte bị sửa trong `ntdll.dll` / `amsi.dll`) là động lực trực tiếp khiến các loader hiện đại như [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]] chuyển từ vá bộ nhớ sang [[Patchless AMSI and ETW Bypass via Hardware Breakpoints]] và [[LoadLibrary Control Flow Redirection]] tự hoàn nguyên byte gốc.

---

## 2. Các kỹ thuật Anti-Tampering & Anti-Analysis tiêu biểu

### 2.1 Kiểm tra toàn vẹn vùng mã (*Runtime Code Integrity*)
- Tự băm (CRC32/SHA-256) vùng `.text` của chính mình lúc chạy để phát hiện **software breakpoint** (`0xCC` / `INT 3`) hoặc lệnh vá nhánh (`JE`/`JNE` -> `NOP`). Nếu mã băm sai lệch, chương trình lập tức thoát hoặc chuyển sang nhánh giả.
- Đối chiếu byte mở đầu của các API hệ thống (ví dụ kiểm tra prologue `4C 8B D1 B8` của `ntdll.dll`) để phát hiện inline hook (`0xE9`).

### 2.2 Làm rối mã và luồng thực thi (*Code & Callback Obfuscation*)
- **Mã rác (*Dead/Junk Code*):** Chèn lời gọi Windows API giả không bao giờ thực thi tới, nhánh `if...else` và vòng lặp vô nghĩa để làm phồng đồ thị luồng điều khiển (CFG) trong IDA/Ghidra.
- **Mã hóa chuỗi bằng PRNG nhẹ:** Dùng [[Linear Congruential Generator (LCG)|LCG-XOR]] để ẩn chuỗi nhạy cảm khỏi `strings` và quy tắc YARA tĩnh.
- **Chuyển hướng qua Windows Callback APIs:** Trong `DllMain` của Kazuar v3 (`hpbprndiLOC.dll`), mã gọi lồng nhau các API nhận hàm callback của hệ điều hành như **`EnumWindows`**, **`EnumSystemCodePagesW`**, **`EnumResourceTypesW`**, **`EnumDesktopsW`** để nhờ OS gọi ngược vào đoạn mã kế tiếp — làm đứt gãy chuỗi tham chiếu chéo (*xrefs*) trong phân tích tĩnh.

### 2.3 Cô lập tiến trình bằng đóng băng luồng (*Sibling Thread Suspension*)
- Hàm `Fxmbrfqx` trong Kazuar v3 duyệt toàn bộ các luồng thuộc tiến trình chủ (`hpbprndi.exe`) và gọi `SuspendThread` lên **mọi luồng ngoại trừ luồng hiện hành**.
- Tác dụng kép:
  1. Đóng băng các luồng giám sát / quét bộ nhớ nội tiến trình của công cụ bảo mật hoặc debugger.
  2. Ngăn mã gốc của `hpbprndi.exe` chạy song song gây xung đột tài nguyên hoặc kết thúc sớm trước khi loader hoàn tất triển khai.

---

## 3. Góc nhìn Phân tích và Phát hiện (Detection Engineering)

1. **Dùng Hardware Breakpoint khi phân tích ngược:** Khi gặp mẫu có kiểm tra checksum `.text` chống `0xCC`, chuyển sang đặt [[Hardware Breakpoints (Dr0-Dr7)|Hardware Breakpoint]] để giữ nguyên byte mã trong bộ nhớ.
2. **Phát hiện hành vi `SuspendThread` hàng loạt:** Một DLL mới nạp không có chữ ký gọi `OpenThread` + `SuspendThread` trên toàn bộ luồng khác của tiến trình chủ là chỉ dấu bất thường rất mạnh.
3. **Kiểm tra đích Callback API:** Đối chiếu con trỏ `lpEnumFunc` truyền vào `EnumWindows` / `EnumDesktopsW` / `EnumSystemCodePagesW` xem có trỏ vào module không ký số hoặc vùng nhớ private hay không.

---

## Liên kết liên quan
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]
- [[LoadLibrary Control Flow Redirection]]
- [[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]
- [[Environmental Keying - Host-Binding]]
- [[Inline Hooking - User-Mode API Hooking]]
- [[NTDLL Unhooking]]
- [[Hardware Breakpoints (Dr0-Dr7)]]

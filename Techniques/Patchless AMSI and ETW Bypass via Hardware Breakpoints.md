---
title: "Patchless AMSI and ETW Bypass via Hardware Breakpoints"
aliases:
  - Patchless AMSI Bypass
  - Patchless ETW Bypass
  - HWBP Hooking
  - Hardware Breakpoint Hooking
  - VEH HWBP Bypass
tags:
  - cyber-security
  - windows-internals
  - edr-telemetry
  - exception-handling
  - research-note
type: technique
created: 2026-12-10
related:
  - "[[Vectored Exception Handling (VEH)]]"
  - "[[Hardware Breakpoints (Dr0-Dr7)]]"
  - "[[Antimalware Scan Interface (AMSI)]]"
  - "[[Event Tracing for Windows (ETW)]]"
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
  - "[[Anti-Tampering]]"
  - "[[Inline Hooking - User-Mode API Hooking]]"
  - "[[NTDLL Unhooking]]"
  - "[[Virtual Memory Protections]]"
  - "[[Windows x64 Calling Convention]]"
---

# Patchless AMSI và ETW Bypass bằng Hardware Breakpoints

> [!abstract] Tóm tắt tổng quan
> **Patchless AMSI & ETW Bypass via Hardware Breakpoints** là một kỹ thuật né tránh cảm biến ở tầng User Mode được các nhóm APT tinh vi (như **Turla** trong [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]) sử dụng nhằm vô hiệu hóa kiểm tra nội dung động của [[Antimalware Scan Interface (AMSI)|AMSI]] và nhật ký truy vết [[Event Tracing for Windows (ETW)|ETW]] mà **không sửa đổi bất kỳ byte mã máy nào** trên các trang thực thi của `amsi.dll` hay `ntdll.dll`. Thay vì gọi `VirtualProtect` để ghi đè byte lệnh (`ret` / `xor eax, eax`), kỹ thuật này tận dụng [[Hardware Breakpoints (Dr0-Dr7)|thanh ghi gỡ lỗi phần cứng (`Dr0`–`Dr7`)]], bộ xử lý ngoại lệ [[Vectored Exception Handling (VEH)|VEH]] và hàm **`NtContinue`** để chuyển hướng luồng CPU ngay tại thời điểm hàm bảo mật sắp thực thi.

---

## 1. Động cơ kiến trúc: Vì sao chuyển từ Memory Patching sang Patchless?

Các phương pháp vô hiệu hóa AMSI và User-Mode ETW đời cũ hoạt động bằng cách gọi `VirtualProtect` chuyển trang `.text` của `amsi.dll` (`AmsiScanBuffer`) hoặc `ntdll.dll` (`EtwEventWrite` / `NtTraceControl`) sang quyền ghi, sau đó vá byte mở đầu bằng lệnh trả về sớm (`mov eax, 0x80070057; ret` hoặc `xor eax, eax; ret`).

Tuy nhiên, các hệ thống EDR hiện đại phát hiện phương pháp vá bộ nhớ (*memory patching*) rất dễ dàng thông qua cơ chế [[Anti-Tampering|anti-tampering]] và toàn vẹn bộ nhớ:
- **Sự kiện ETW-TI `PROTECTVM`:** Ghi nhận ngay lập tức việc đổi quyền trang mã `.text` của DLL hệ thống.
- **Copy-on-Write Forensics (`QueryWorkingSetEx`):** Các trang mã bị ghi đè mất trạng thái chia sẻ (`Shared == 0`), giống hệt dấu vết của [[NTDLL Unhooking]].
- **Quét toàn vẹn chữ ký hàm:** So sánh byte đầu của `AmsiScanBuffer` / `EtwEventWrite` trong RAM với bản sạch trên đĩa sẽ phát hiện ngay sai lệch.

| Tiêu chí kiến trúc | Memory Patching cổ điển (`VirtualProtect` + ghi `RET`) | [[NTDLL Unhooking]] (Khôi phục `.text`) | Patchless Bypass via Hardware Breakpoints (`Dr0`–`Dr7` + VEH) |
| :--- | :--- | :--- | :--- |
| **Ghi đè byte mã trong RAM** | Có (`amsi.dll` / `ntdll.dll`) | Có (toàn bộ `.text` của `ntdll.dll`) | **Không** — toàn bộ byte mã `.text` giữ nguyên 100% |
| **Kích hoạt `NtProtectVirtualMemory`** | Có (dễ kích hoạt ETW-TI `PROTECTVM`) | Có (`PAGE_EXECUTE_WRITECOPY`) | **Không** |
| **Kích hoạt Copy-on-Write (`Shared=0`)** | Có | Có | **Không** |
| **Phạm vi tác động** | Toàn tiến trình | Toàn tiến trình | **Theo từng luồng** (*per-thread*, phụ thuộc thanh ghi `Dr0`–`Dr7` của luồng đó) |
| **Dấu vết phòng thủ chính** | Sửa trang mã, đổi quyền bảo vệ bộ nhớ | Tách trang Private Working Set trên `ntdll.dll` | Đăng ký VEH bất thường, gọi `GetThreadContext` + `NtContinue`, giá trị khác 0 trong `Dr0`–`Dr7` |

---

## 2. Quy trình kỹ thuật từng bước (6 giai đoạn)

Kỹ thuật này biến chính bộ xử lý x86-64 thành cơ chế chặn hàm ở tầng phần cứng theo chu trình 6 bước (quan sát trực tiếp trong cả **Stage 1 Native Loader** lẫn **Stage 2 COM-visible .NET Assembly** của Kazuar v3):

```mermaid
flowchart TD
    S1["1. Đăng ký Vectored Exception Handler<br/>AddVectoredExceptionHandler(1, Handler)"] --> S2["2. Phân giải địa chỉ hàm mục tiêu<br/>NtTraceControl (ntdll.dll) & AmsiScanBuffer (amsi.dll)"]
    S2 --> S3["3. Lấy ảnh chụp trạng thái luồng hiện tại<br/>GetThreadContext(GetCurrentThread(), &ctx)"]
    S3 --> S4["4. Nạp địa chỉ vào thanh ghi gỡ lỗi phần cứng<br/>ctx.Dr0 = &NtTraceControl<br/>ctx.Dr1 = &AmsiScanBuffer<br/>Bật bit kích hoạt cục bộ trong ctx.Dr7"]
    S4 --> S5["5. Áp đặt trạng thái tức thời vào CPU<br/>NtContinue(&ctx, FALSE)"]
    S5 --> S6["6. Chặn bắt ngoại lệ EXCEPTION_SINGLE_STEP (0x80000004)<br/>CPU dừng ngay đầu hàm mục tiêu -> Chuyển quyền về VEH"]
    S6 --> B1["Nhánh ETW (RIP == Dr0 / NtTraceControl)<br/>Giả lập hoàn tất thành công (RAX = STATUS_SUCCESS)<br/>Bỏ qua thân hàm ghi nhật ký"]
    S6 --> B2["Nhánh AMSI (RIP == Dr1 / AmsiScanBuffer)<br/>Đọc con trỏ AMSI_RESULT trên stack -> Ghi AMSI_RESULT_CLEAN<br/>Đặt RAX = S_OK (0)"]
    B1 --> Ret["Điều chỉnh RIP = địa chỉ trả về tại [RSP]<br/>Tăng RSP += 8 (mô phỏng lệnh RET)<br/>Trả về EXCEPTION_CONTINUE_EXECUTION"]
    B2 --> Ret
```

### Phân tích cơ chế từng bước ở mức kiến trúc

1. **Đăng ký trình xử lý ngoại lệ toàn tiến trình (VEH):**
   Gọi `AddVectoredExceptionHandler` với tham số ưu tiên đầu danh sách (`First = 1`). Mọi ngoại lệ phần cứng phát sinh trong tiến trình sẽ đi qua hàm này đầu tiên trước khi tới SEH.
2. **Định vị địa chỉ hàm giám sát:**
   Phân giải địa chỉ ảo trong bộ nhớ của hai điểm chốt chặn chính:
   - `ntdll!NtTraceControl` (điều khiển luồng truy vết ETW user-mode).
   - `amsi!AmsiScanBuffer` (quét bộ đệm bộ nhớ cho script và .NET assembly nạp phản chiếu).
3. **Chụp ngữ cảnh CPU (`GetThreadContext`):**
   Thu nhận cấu trúc `CONTEXT` của luồng hiện tại để chỉnh sửa các thanh ghi debug một cách có kiểm soát mà chưa làm gián đoạn ngay luồng lệnh.
4. **Cấu hình Hardware Execution Breakpoints (`Dr0`, `Dr1`, `Dr7`):**
   Gán địa chỉ `NtTraceControl` vào `Dr0`, địa chỉ `AmsiScanBuffer` vào `Dr1`, và bật các bit cục bộ `L0`, `L1` (chế độ *break on execution*, độ dài 1 byte) trong `Dr7` (xem chi tiết sơ đồ bit tại [[Hardware Breakpoints (Dr0-Dr7)]]).
5. **Cam kết trạng thái ngay lập tức bằng `NtContinue`:**
   Thay vì dùng `SetThreadContext` (vốn không ổn định trên chính luồng đang chạy và bị EDR theo dõi chặt), gọi trực tiếp **`NtContinue`** từ `ntdll.dll`. Nhân Windows lập tức áp đặt cấu trúc `CONTEXT` mới vào CPU — các điểm dừng phần cứng có hiệu lực tức thì ngay lệnh tiếp theo.
6. **Chặn bắt và giả mạo kết quả trong VEH (`EXCEPTION_SINGLE_STEP`):**
   Khi tiến trình (hoặc .NET CLR khi nạp assembly) gọi vào `NtTraceControl` hoặc `AmsiScanBuffer`, phần cứng CPU phát sinh ngoại lệ `0x80000004` (`EXCEPTION_SINGLE_STEP`) ngay tại byte đầu tiên của hàm. Trình xử lý VEH kiểm tra `ContextRecord->Rip` so với `Dr0`/`Dr1` và thao tác theo đúng [[Windows x64 Calling Convention|quy ước gọi hàm x64]]:
   - **Với ETW (`NtTraceControl`):** Bỏ qua hoàn toàn thân hàm truy vết (đặt giá trị trả về thành công không lỗi trong `RAX`), làm mù cơ chế thu thập sự kiện ở tầng user-mode.
   - **Với AMSI (`AmsiScanBuffer`):** Truy cập ngăn xếp (`RSP`) để lấy tham số thứ 6 (`AMSI_RESULT*` nằm tại vị trí tham số stack theo Microsoft x64 ABI), ghi giá trị **`AMSI_RESULT_CLEAN`** vào vùng nhớ đích và gán **`RAX = S_OK` (`0`)** để báo cho runtime rằng quá trình quét đã hoàn tất an toàn.
   - **Bỏ qua thân hàm (Control Flow Skip):** Đọc địa chỉ trả về của caller trên đỉnh ngăn xếp (`[RSP]`), gán trực tiếp vào thanh ghi **`RIP`**, cộng `RSP` thêm 8 byte (tương đương một lệnh `RET` ảo), rồi trả về **`EXCEPTION_CONTINUE_EXECUTION`**. Phía gọi hàm nhận kết quả "sạch" như thể hàm bảo mật đã thực thi xong hoàn toàn.

---

## 3. Tái hiện trong môi trường Managed (.NET / C#)

Một đặc điểm đáng chú ý trong **Stage 2 (`jtjdypzmb.yqg`)** của [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]] là kỹ thuật này không chỉ dừng ở tầng C/C++ mà còn được **tái triển khai hoàn toàn trong mã C# (.NET)** (cần thiết vì Stage 2 chạy trong tiến trình `dllhost.exe` độc lập, nơi các thanh ghi `Dr0`–`Dr7` thiết lập ở `hpbprndi.exe` không được kế thừa!):

| Thành phần Native (C/C++) | Tương đương Managed (.NET / C#) trong Kazuar v3 Stage 2 | Mục đích phân tích / nhận diện |
| :--- | :--- | :--- |
| Con trỏ hàm C lấy từ `GetProcAddress` | `Marshal.GetDelegateForFunctionPointer` + `[UnmanagedFunctionPointer]` | Ánh xạ trực tiếp địa chỉ hàm unmanaged (`NtContinue`, `GetThreadContext`, `AddVectoredExceptionHandler`) thành delegate gọi được từ C#. |
| Con trỏ `PEXCEPTION_POINTERS` / `PCONTEXT` | `System.Runtime.InteropServices.Marshal` (`ReadIntPtr`, `WriteInt64`, `StructureToPtr`) | Đọc và chỉnh sửa trực tiếp các offset của thanh ghi `Dr0`–`Dr7`, `RIP`, `RAX`, `RSP` trong bộ nhớ native. |
| Mục đích vận hành | Chặn `AmsiScanBuffer` và `NtTraceControl` ngay trong tiến trình `dllhost.exe` trước khi giải mã và gọi `Assembly.Load` nạp các module Kazuar v3 (`KERNEL`, `WORKER`, `BRIDGE`). | Lý do các chuỗi metadata như `GetDelegateForFunctionPointer` và `UnmanagedFunctionPointerAttribute` trở thành chỉ dấu cốt lõi trong quy tắc YARA phát hiện Stage 2! |

---

## 4. Giới hạn kỹ thuật và Góc nhìn phòng thủ (Detection Engineering)

Dù loại bỏ hoàn toàn dấu vết sửa đổi bộ nhớ `.text`, Patchless HWBP Bypass vẫn có nhiều giới hạn cấu trúc mà hệ thống phòng thủ hiện đại khai thác được:

### 4.1 Giới hạn cố hữu
1. **Phạm vi theo luồng (*Per-Thread Scope*):** Thanh ghi `Dr0`–`Dr7` gắn riêng với từng luồng. Nếu một luồng mới được tạo bởi CLR hoặc ứng dụng mà không thiết lập lại debug registers, `AmsiScanBuffer`/`NtTraceControl` trên luồng đó vẫn hoạt động bình thường.
2. **Tối đa 4 địa chỉ đồng thời:** Kiến trúc x86-64 chỉ có đúng 4 thanh ghi địa chỉ (`Dr0`–`Dr3`).
3. **Không vô hiệu hóa được Kernel Telemetry:** Mọi sự kiện từ **ETW-TI (Ring 0)**, minifilter hệ thống tệp, callback nạp ảnh (`PsSetLoadImageNotifyRoutine`) và giám sát mạng tầng nhân đều nằm ngoài tầm với của VEH/HWBP.

### 4.2 Tín hiệu phát hiện cho Blue Team & Threat Hunting
1. **Kiểm tra trạng thái thanh ghi gỡ lỗi (`Dr0`–`Dr7`) của các tiến trình không phải Debugger:**
   - Trong một tiến trình bình thường (như `hpbprndi.exe` hoặc `dllhost.exe`), `Dr0`–`Dr3` và `Dr7` luôn bằng `0` khi không có trình gỡ lỗi gắn vào.
   - Cảm biến EDR hoặc công cụ săn tìm (*memory/thread scanner*) gọi `GetThreadContext(..., CONTEXT_DEBUG_REGISTERS)` định kỳ (hoặc tại thời điểm callback sự kiện nhạy cảm) để phát hiện bất kỳ luồng nào có `Dr0`–`Dr3` trỏ thẳng vào địa chỉ của `AmsiScanBuffer`, `EtwEventWrite`, `NtTraceEvent`, hoặc `NtTraceControl`!
2. **Kiểm toán danh sách VEH (`LdrpVectorHandlerList`):**
   - Kiểm tra xem một tiến trình nhạy cảm (như `dllhost.exe` vừa nạp CLR) có đăng ký Vectored Exception Handler trỏ vào vùng nhớ private (unbacked) hoặc DLL không có chữ ký số hay không.
3. **Giám sát chuỗi API bất thường trong .NET Assembly (Static & YARA):**
   - Các tệp .NET kích thước nhỏ (`< 100 KB`) nhưng nhập đồng thời `GetDelegateForFunctionPointer`, `UnmanagedFunctionPointerAttribute`, `ComVisibleAttribute`, `System.Reflection` và phân giải động `AddVectoredExceptionHandler` / `NtContinue` là dấu hiệu nhận diện rất mạnh (như luật YARA `turla_kazuar_v3_com_visible_app` trong bài phân tích Kazuar v3).
4. **Giám sát gọi trực tiếp `NtContinue` / `NtSetContextThread`:**
   - Phát hiện hành vi gọi `NtContinue` từ ngoài luồng xử lý ngoại lệ hợp lệ của `ntdll!KiUserExceptionDispatcher`.

---

## 5. Bản đồ khái niệm liên quan (Satellite Notes)

- [[Vectored Exception Handling (VEH)]] — Xử lý ngoại lệ toàn tiến trình và vai trò nguyên tử của `NtContinue`.
- [[Hardware Breakpoints (Dr0-Dr7)]] — Thanh ghi gỡ lỗi phần cứng `Dr0`–`Dr7`, `EXCEPTION_SINGLE_STEP` và Resume Flag.
- [[Antimalware Scan Interface (AMSI)]] — Cơ chế `AmsiScanBuffer`, bố cục tham số thứ 6 `AMSI_RESULT*` và quét .NET CLR 4.8+.
- [[Event Tracing for Windows (ETW)]] — Phân tầng User-Mode ETW (`NtTraceControl`) vs. Kernel-Mode ETW-TI.
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]] — Case study thực tế triển khai kỹ thuật này ở cả Stage 1 (C/C++) lẫn Stage 2 (C#/.NET trong `dllhost.exe`).
- [[Anti-Tampering]] — Lý do kiểm tra toàn vẹn của EDR thúc đẩy các kỹ thuật né tránh không vá byte (*patchless*).
- [[Inline Hooking - User-Mode API Hooking]] — So sánh cơ chế chặn bằng vá byte mã máy (`JMP`) với chặn bằng ngoại lệ phần cứng (`Dr0`–`Dr7`).
- [[NTDLL Unhooking]] — So sánh dấu vết bộ nhớ (`Copy-on-Write` / `PROTECTVM`) giữa unhooking, patching và patchless HWBP.
- [[Windows x64 Calling Convention]] — Bố cục thanh ghi `RAX`, `RIP`, `RSP` và vị trí tham số thứ 6 trên stack của `AmsiScanBuffer`.

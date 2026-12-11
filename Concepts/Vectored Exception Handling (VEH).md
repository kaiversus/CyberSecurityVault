---
title: "Vectored Exception Handling (VEH)"
aliases:
  - VEH
  - AddVectoredExceptionHandler
  - EXCEPTION_POINTERS
  - NtContinue
  - KiUserExceptionDispatcher
tags:
  - cyber-security
  - windows-internals
  - exception-handling
  - concept-note
type: concept
created: 2026-12-10
related:
  - "[[Hardware Breakpoints (Dr0-Dr7)]]"
  - "[[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]"
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
  - "[[Windows Native API]]"
  - "[[Thread Environment Block (TEB)]]"
---

# Vectored Exception Handling (VEH)

> [!abstract] Định nghĩa
> **Vectored Exception Handling (VEH)** là cơ chế xử lý ngoại lệ có phạm vi **toàn tiến trình (*process-wide*)** trên Windows, được đăng ký động tại thời điểm chạy bằng `AddVectoredExceptionHandler`. Khác với *Structured Exception Handling (SEH)* gắn cục bộ với từng khung ngăn xếp (*stack frame*), VEH chạy đầu tiên ngay khi `ntdll!KiUserExceptionDispatcher` nhận ngoại lệ từ nhân, đồng thời trao cho hàm xử lý quyền đọc và sửa trực tiếp cấu trúc thanh ghi CPU **`CONTEXT`** (`RIP`, `RAX`, `RSP`, `Dr0`–`Dr7`) của luồng gặp ngoại lệ.

---

## 1. So sánh VEH và SEH

| Tiêu chí kiến trúc | SEH (Structured Exception Handling) | VEH (Vectored Exception Handling) |
| :--- | :--- | :--- |
| **Phạm vi tác động** | Cục bộ theo từng hàm / từng luồng (lưu trong [[Thread Environment Block (TEB)\|TEB]] hoặc bảng `.pdata` x64). | **Toàn tiến trình** — quản lý bởi danh sách liên kết `LdrpVectorHandlerList` trong `ntdll.dll`. |
| **Thứ tự ưu tiên gọi** | Chỉ được gọi sau khi mọi trình xử lý VEH trả về `EXCEPTION_CONTINUE_SEARCH`. | **Chạy đầu tiên** (khi tham số `First != 0`) ngay sau khi nhân trả ngoại lệ về Ring 3 (nếu không có debugger chặn trước). |
| **Truy cập `CONTEXT`** | Hạn chế ở mức bộ lọc ngoại lệ của từng khung hàm. | Nhận trực tiếp `PEXCEPTION_POINTERS` gồm `ExceptionRecord` và `ContextRecord` (`PCONTEXT`). |

---

## 2. Vòng đời xử lý ngoại lệ và giá trị trả về của VEH

Khi một ngoại lệ xảy ra (ví dụ `EXCEPTION_SINGLE_STEP` từ [[Hardware Breakpoints (Dr0-Dr7)]]):
1. Nhân Windows chuyển quyền về `ntdll!KiUserExceptionDispatcher` ở User Mode.
2. Trình điều phối duyệt danh sách các hàm VEH đã đăng ký và truyền `PEXCEPTION_POINTERS`.
3. Bên trong hàm VEH, mã có thể đọc mã lỗi (`ExceptionRecord->ExceptionCode`), kiểm tra địa chỉ lệnh (`ContextRecord->Rip`), và chỉnh sửa các thanh ghi (`RAX`, `RIP`, `RSP`, `EFlags`) hoặc bộ nhớ stack.
4. Hàm VEH trả về một trong hai hằng số:
   - **`EXCEPTION_CONTINUE_EXECUTION` (`-1`):** Báo hệ điều hành nạp lại cấu trúc `CONTEXT` đã chỉnh sửa vào CPU (thông qua `NtContinue`) và tiếp tục thực thi ngay tại `RIP` mới.
   - **`EXCEPTION_CONTINUE_SEARCH` (`0`):** Bỏ qua, chuyển ngoại lệ sang hàm VEH tiếp theo hoặc xuống SEH.

---

## 3. Vai trò của `NtContinue` khi cam kết `CONTEXT`

Để áp đặt cấu trúc `CONTEXT` đã chỉnh sửa (ví dụ nạp địa chỉ vào `Dr0`–`Dr7` sau khi gọi `GetThreadContext`) trực tiếp lên luồng đang chạy:
- **`SetThreadContext`:** Tài liệu Microsoft khuyến cáo không ổn định nếu gọi trực tiếp lên chính luồng đang thực thi mà không tạm dừng nó; ngoài ra API này nằm trong danh sách giám sát trọng tâm của EDR.
- **`NtContinue(PCONTEXT ContextRecord, BOOLEAN TestAlert)` (trong `ntdll.dll`):** Là [[Windows Native API|Native API]] mà chính `KiUserExceptionDispatcher` dùng để phục hồi ngữ cảnh sau ngoại lệ. Gọi trực tiếp `NtContinue` yêu cầu nhân Windows lập tức loại bỏ trạng thái thanh ghi hiện hành và áp đặt toàn bộ `ContextRecord` vào CPU một cách nguyên tử và tức thời — đây là lý do [[Patchless AMSI and ETW Bypass via Hardware Breakpoints]] ưu tiên chuỗi `GetThreadContext` → chỉnh `Dr0`/`Dr1`/`Dr7` → `NtContinue`.

---

## 4. Góc nhìn phòng thủ và Phát hiện

- **Kiểm toán `LdrpVectorHandlerList`:** Quét danh sách trình xử lý VEH của tiến trình để phát hiện hàm callback trỏ vào vùng nhớ private (*unbacked memory*) hoặc DLL không có chữ ký số.
- **Giám sát gọi trực tiếp `NtContinue`:** Cảnh báo khi `NtContinue` được gọi từ ngoài luồng xử lý ngoại lệ hợp lệ của `ntdll!KiUserExceptionDispatcher`.

---

## Liên kết liên quan
- [[Hardware Breakpoints (Dr0-Dr7)]]
- [[Patchless AMSI and ETW Bypass via Hardware Breakpoints]]
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]
- [[Windows Native API]]
- [[Thread Environment Block (TEB)]]

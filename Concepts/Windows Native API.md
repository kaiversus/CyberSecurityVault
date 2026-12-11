---
title: "Windows Native API"
aliases:
  - Native API
  - NtAllocateVirtualMemory
  - NtProtectVirtualMemory
  - NtCreateThreadEx
  - NtWaitForSingleObject
  - NtOpenSection
  - NTSTATUS
  - UNICODE_STRING
  - OBJECT_ATTRIBUTES
tags:
  - cyber-security
  - windows-internals
  - os-architecture
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Virtual Memory Protections]]"
  - "[[Windows System Calls (Syscalls)]]"
  - "[[Windows x64 Calling Convention]]"
  - "[[KnownDlls]]"
  - "[[Vectored Exception Handling (VEH)]]"
  - "[[Hell's Gate]]"
  - "[[NTDLL Unhooking]]"
---

# Windows Native API

> [!abstract] Định nghĩa
> **Windows Native API** (các hàm có tiền tố `Nt*` / `Zw*` xuất ra bởi `ntdll.dll`) là tầng giao diện lập trình thấp nhất ở User Mode kết nối trực tiếp tới các dịch vụ nhân Windows qua [[Windows System Calls (Syscalls)|system calls]]. Mọi hàm Win32 API bậc cao (`VirtualAlloc`, `VirtualProtect`, `CreateThread`...) cuối cùng đều chuyển đổi tham số và gọi xuống hàm Native API tương ứng.

---

## 1. Ánh xạ Win32 API sang Native API (`ntdll.dll`)

| Vai trò chức năng | Win32 API (`kernel32.dll` / `kernelbase.dll`) | Native API (`ntdll.dll`) |
| :--- | :--- | :--- |
| **Cấp phát bộ nhớ ảo** | `VirtualAlloc` / `VirtualAllocEx` | `NtAllocateVirtualMemory` |
| **Thay đổi quyền trang nhớ** | `VirtualProtect` / `VirtualProtectEx` | `NtProtectVirtualMemory` |
| **Tạo luồng thực thi** | `CreateThread` / `CreateRemoteThread` | `NtCreateThreadEx` |
| **Đồng bộ / Chờ đối tượng** | `WaitForSingleObject` | `NtWaitForSingleObject` |
| **Mở Kernel Section Object** | `OpenFileMapping` *(giới hạn trong `\BaseNamedObjects`)* | `NtOpenSection` *(toàn bộ Object Manager, gồm [[KnownDlls\|`\KnownDlls`]])* |
| **Khôi phục ngữ cảnh CPU** | `SetThreadContext` | `NtContinue` / `NtSetContextThread` |

### Khác biệt cấu trúc: `VirtualAlloc` vs. `NtAllocateVirtualMemory`

| Khía cạnh | `VirtualAlloc` (Win32) | `NtAllocateVirtualMemory` (Native) | Lý do thiết kế |
| :--- | :--- | :--- | :--- |
| **Tiến trình đích** | Ngầm định tiến trình hiện tại | `HANDLE ProcessHandle` tường minh | Một dịch vụ nhân dùng chung cho cả cục bộ (`(HANDLE)-1`) lẫn xuyên tiến trình. |
| **Địa chỉ nền** | `LPVOID lpAddress` (vào) | `PVOID *BaseAddress` (vào/ra) | Nhân ghi trả lại địa chỉ đã căn chỉnh trang qua con trỏ kép. |
| **Kích thước** | `SIZE_T dwSize` (vào) | `PSIZE_T RegionSize` (vào/ra) | Nhân tự làm tròn lên bội số trang (4 KB) và trả về kích thước thực. |
| **Giá trị trả về** | `LPVOID` (hoặc `NULL`) | Mã **`NTSTATUS`** | Tách biệt kết quả chẩn đoán lỗi khỏi dữ liệu đầu ra. |

---

## 2. Ngữ nghĩa tham số đặc thù và mã trạng thái `NTSTATUS`

- **Đơn vị thời gian của `NtWaitForSingleObject`:** Nhận `PLARGE_INTEGER` theo **khoảng 100 nano-giây** (khác với mili-giây của `WaitForSingleObject`): số âm = thời gian chờ tương đối (vd: `-10000000LL * 60` = 60 giây), số dương = mốc thời gian tuyệt đối, `nullptr` = chờ vô hạn (`INFINITE`).
- **Định danh đối tượng Object Manager trong `NtOpenSection`:** Sử dụng **`UNICODE_STRING`** (chuỗi UTF-16 có độ dài đếm sẵn, vd `L"\\KnownDlls\\ntdll.dll"`) bọc trong **`OBJECT_ATTRIBUTES`** khởi tạo bằng macro `InitializeObjectAttributes(..., OBJ_CASE_INSENSITIVE, ...)`.
- **Giá trị trả về `NTSTATUS` (số nguyên có dấu 32-bit trong `EAX`/`RAX`):**
  - `0x00000000` (`STATUS_SUCCESS`): Thành công.
  - `0x00000000` – `0x3FFFFFFF`: Thành công / thông tin (`NT_SUCCESS(status) == true`).
  - `0x80000000` – `0xBFFFFFFF`: Cảnh báo.
  - `0xC0000000` – `0xFFFFFFFF`: Lỗi (vd: `0xC0000005` = `STATUS_ACCESS_VIOLATION`).

---

## Liên kết liên quan
- [[Virtual Memory Protections]]
- [[Windows System Calls (Syscalls)]]
- [[Windows x64 Calling Convention]]
- [[KnownDlls]]
- [[Vectored Exception Handling (VEH)]]
- [[Hell's Gate]]
- [[NTDLL Unhooking]]

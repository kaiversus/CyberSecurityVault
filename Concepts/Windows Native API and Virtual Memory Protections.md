---
title: "Windows Native API and Virtual Memory Protections"
aliases:
  - Native API
  - NtAllocateVirtualMemory
  - NtProtectVirtualMemory
  - NtCreateThreadEx
  - NtWaitForSingleObject
  - NtOpenSection
  - Virtual Memory Protection
  - PAGE_EXECUTE_WRITECOPY
  - Copy-on-Write
  - W^X
tags:
  - cyber-security
  - windows-internals
  - memory-management
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Hell's Gate]]"
  - "[[NTDLL Unhooking]]"
  - "[[Windows System Calls and Direct Syscalls]]"
  - "[[User-Mode API Hooking and Inline Hooking]]"
  - "[[Windows x64 Calling Convention and Syscall ABI]]"
  - "[[Windows Section Objects, File Mapping, and KnownDlls]]"
---

# Windows Native API và quyền bảo vệ bộ nhớ ảo (Virtual Memory Protections)

> [!abstract] Định nghĩa
> **Windows Native API** (các hàm có tiền tố `Nt*` / `Zw*` được export bởi `ntdll.dll`) là tầng giao diện lập trình thấp nhất ở User Mode kết nối trực tiếp tới các dịch vụ của nhân Windows. Hiểu rõ ngữ nghĩa tham số của Native API — cùng cơ chế **Virtual Memory Page Protections** (quyền bảo vệ trang nhớ), nguyên lý **W^X (Write XOR Execute)** và cơ chế **Copy-on-Write (`PAGE_EXECUTE_WRITECOPY`)** — là kiến thức nền tảng cho cả kỹ thuật hệ thống lẫn phân tích telemetry phòng thủ.

---

## 1. Win32 API so với Windows Native API

Các hàm Win32 API bậc cao giúp lập trình viên thao tác dễ dàng bằng cách che giấu handle tiến trình, mã lỗi nhân và các tham số con trỏ kép. Tuy nhiên bên dưới, mọi lời gọi Win32 đều dịch sang hàm Native API tương ứng:

| Vai trò chức năng | Win32 API (`kernel32.dll` / `kernelbase.dll`) | Native API (`ntdll.dll`) |
| :--- | :--- | :--- |
| **Cấp phát bộ nhớ ảo** | `VirtualAlloc` / `VirtualAllocEx` | `NtAllocateVirtualMemory` |
| **Thay đổi quyền trang nhớ** | `VirtualProtect` / `VirtualProtectEx` | `NtProtectVirtualMemory` |
| **Tạo luồng thực thi** | `CreateThread` / `CreateRemoteThread` | `NtCreateThreadEx` |
| **Đồng bộ / Chờ đối tượng** | `WaitForSingleObject` | `NtWaitForSingleObject` |
| **Mở Kernel Section Object** | `OpenFileMapping` *(giới hạn trong `\BaseNamedObjects`)* | `NtOpenSection` *(toàn bộ Object Manager, gồm `\KnownDlls`)* |

### Khác biệt cấu trúc: `VirtualAlloc` vs. `NtAllocateVirtualMemory`

| Khía cạnh | `VirtualAlloc` (Win32) | `NtAllocateVirtualMemory` (Native) | Lý do thiết kế |
| :--- | :--- | :--- | :--- |
| **Tiến trình đích** | Ngầm định tiến trình hiện tại | Tham số rõ ràng `HANDLE ProcessHandle` | Một dịch vụ nhân duy nhất phục vụ cả cục bộ (`(HANDLE)-1`) lẫn xuyên tiến trình. |
| **Địa chỉ nền** | `LPVOID lpAddress` (vào) | `PVOID *BaseAddress` (vào/ra) | Nhân ghi trả lại địa chỉ đã căn chỉnh trang qua con trỏ kép. |
| **Kích thước vùng nhớ** | `SIZE_T dwSize` (vào) | `PSIZE_T RegionSize` (vào/ra) | Nhân tự làm tròn lên bội số kích thước trang (thường 4 KB) và trả về kích thước thực. |
| **Giá trị trả về** | Con trỏ `LPVOID` (hoặc `NULL`) | Mã trạng thái `NTSTATUS` | Tách biệt kết quả chẩn đoán lỗi (xem [[Windows x64 Calling Convention and Syscall ABI|NTSTATUS]]) khỏi dữ liệu đầu ra. |

### Đơn vị thời gian trong `NtWaitForSingleObject`
Trong khi `WaitForSingleObject` của Win32 nhận thời gian chờ tính bằng mili-giây (`ms`), `NtWaitForSingleObject` nhận con trỏ `PLARGE_INTEGER` tính theo **khoảng 100 nano-giây**:
- **Số âm** (ví dụ `-10000000LL * 60`): Thời gian chờ **tương đối** (60 giây tính từ hiện tại).
- **Số dương:** Mốc thời gian hệ thống **tuyệt đối**.
- **`nullptr`:** Chờ vô hạn (`INFINITE`).

### Định danh đối tượng nhân trong `NtOpenSection`
Khác với các API Win32 nhận chuỗi đường dẫn đơn giản và tự động gắn tiền tố `\BaseNamedObjects\`, hàm **`NtOpenSection`** duyệt toàn bộ không gian tên Windows Object Manager thông qua hai cấu trúc nhân:
- **`UNICODE_STRING`**: Chuỗi UTF-16 có độ dài đếm sẵn (ví dụ `L"\\KnownDlls\\ntdll.dll"`).
- **`OBJECT_ATTRIBUTES`**: Khởi tạo bằng macro **`InitializeObjectAttributes`** kèm cờ **`OBJ_CASE_INSENSITIVE`** (xem mã nguồn chi tiết trong [[Windows Section Objects, File Mapping, and KnownDlls]]).

---

## 2. Quyền bảo vệ trang nhớ và nguyên lý W^X

Windows thực thi quyền truy cập bộ nhớ ở mức bảng trang phần cứng (*Page Table Entry — PTE*, tận dụng bit **NX / No-Execute** của CPU x86-64, gọi là **Data Execution Prevention — DEP**). Bốn hằng số quyền quan trọng nhất trong nghiên cứu bảo mật gồm:

| Hằng số quyền | Read (Đọc) | Write (Ghi) | Execute (Thực thi) | Copy-on-Write | Hồ sơ bảo mật & Telemetry |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`PAGE_READWRITE` (RW)** | Có | Có | Không | Không | Chuẩn cho vùng đệm dữ liệu, heap và stack. Không thể chạy lệnh CPU. |
| **`PAGE_EXECUTE_READ` (RX)** | Có | Không | Có | Không | Chuẩn cho vùng mã bất biến (`.text` của các file PE đã nạp). |
| **`PAGE_EXECUTE_READWRITE` (RWX)** | Có | Có | Có | Không | Vi phạm nguyên lý **W^X**; hiếm gặp ngoài trình biên dịch JIT (trình duyệt, .NET CLR). Bị EDR gắn cờ rủi ro cao. |
| **`PAGE_EXECUTE_WRITECOPY` (WCX)** | Có | Có *(bản sao riêng)* | Có | **Có** | Dùng khi cần chỉnh sửa section `.text` dùng chung của DLL hệ thống (như `ntdll.dll`), kích hoạt tách bản sao riêng cho tiến trình. |

### Cơ chế Copy-on-Write (`PAGE_EXECUTE_WRITECOPY`) trên DLL hệ thống dùng chung

Các DLL lõi như `ntdll.dll` và `kernel32.dll` được nạp trong gần như mọi tiến trình trên máy. Để tiết kiệm RAM vật lý, Windows Memory Manager ánh xạ section `.text` của chúng vào **cùng các trang RAM vật lý dùng chung** (mang quyền `PAGE_EXECUTE_READ`).

Nếu một tiến trình cần sửa nội dung trang mã đó (ví dụ trong quá trình relocation, EDR cài inline hook, hoặc [[NTDLL Unhooking]]), việc ghi thẳng vào khung RAM vật lý dùng chung sẽ làm hỏng toàn bộ các tiến trình khác. Windows giải quyết bằng **Copy-on-Write (CoW)**:

```mermaid
flowchart LR
    Shared["Khung RAM vật lý dùng chung<br/>(ntdll.dll .text, PAGE_EXECUTE_READ)"]
    Shared --> P1["Tiến trình A (không chỉnh sửa)<br/>Vẫn trỏ tới khung RAM dùng chung"]
    Shared -- "Tiến trình B gọi VirtualProtect<br/>(PAGE_EXECUTE_WRITECOPY) rồi ghi" --> Private["Kernel cấp phát trang RAM vật lý RIÊNG<br/>Chép nội dung cũ sang & áp dụng thay đổi<br/>(Shared bit = 0 trong Working Set)"]
    Private --> P2["Tiến trình B (đã chỉnh sửa)<br/>Khôi phục quyền về PAGE_EXECUTE_READ"]
```

```cpp
// Minh họa chu trình đổi quyền Copy-on-Write và khôi phục quyền gốc
DWORD dwOldProtection = 0;

// 1. Chuyển vùng .text của module sang PAGE_EXECUTE_WRITECOPY
if (VirtualProtect(pTargetSection, sSectionSize, PAGE_EXECUTE_WRITECOPY, &dwOldProtection)) {
    // 2. Mọi thao tác ghi lúc này sẽ kích hoạt Copy-on-Write tách trang riêng cho tiến trình hiện tại
    // ... (thao tác đồng bộ/chỉnh sửa dữ liệu trong phạm vi tiến trình) ...

    // 3. Khôi phục quyền gốc (thường là PAGE_EXECUTE_READ)
    VirtualProtect(pTargetSection, sSectionSize, dwOldProtection, &dwOldProtection);
}
```

> [!info] Dấu vết điều tra số (Forensics) của Copy-on-Write
> Ngay cả sau khi khôi phục quyền về `PAGE_EXECUTE_READ`, các trang `.text` đã bị ghi đè của `ntdll.dll` sẽ **vĩnh viễn mất trạng thái dùng chung** (`Shared == 0` khi truy vấn bằng `QueryWorkingSetEx`). Công cụ memory forensics và cảm biến EDR có thể quét Working Set để phát hiện bất kỳ tiến trình nào có trang mã `ntdll.dll` bị tách thành trang riêng (*private working-set page*).

### Ý nghĩa của nguyên lý W^X (Write XOR Execute)
Nguyên lý **Write XOR Execute (W^X)** yêu cầu một trang nhớ không bao giờ vừa được phép ghi vừa được phép thực thi cùng lúc:
1. **Cấp phát trực tiếp `RWX` (`PAGE_EXECUTE_READWRITE`):** Ngay lập tức bị bộ quét bộ nhớ đánh dấu bất thường vì dữ liệu ghi vào có thể chạy ngay mà không cần bước chuyển quyền.
2. **Chuyển đổi hai bước (`RW` -> `RX`):** Các hệ thống hợp lệ (như JIT engine) cấp phát `PAGE_READWRITE`, ghi mã máy xong rồi gọi `NtProtectVirtualMemory` để đổi sang `PAGE_EXECUTE_READ`.
3. **Lý do EDR tập trung giám sát `NtProtectVirtualMemory`:** Vì chuyển vùng nhớ riêng (*unbacked private memory*) từ `RW` sang `RX` là mắt xích trung tâm của nạp mã động, EDR thường đặt [[User-Mode API Hooking and Inline Hooking|inline hook]] và theo dõi ETW-TI ngay tại `NtProtectVirtualMemory` và `NtAllocateVirtualMemory`.

---

## 3. Vai trò trong nghiên cứu an toàn hệ thống

- **[[Hell's Gate]]:** Sử dụng bộ 4 hàm Native API (`NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtCreateThreadEx`, `NtWaitForSingleObject`) làm mô hình chuẩn minh họa gọi dịch vụ nhân qua [[Windows System Calls and Direct Syscalls|direct syscalls]].
- **[[NTDLL Unhooking]]:** Dựa trên `PAGE_EXECUTE_WRITECOPY` để tạm thời mở quyền ghi cho section `.text` của `ntdll.dll`, và dùng `NtOpenSection` khi lấy bản sạch từ `\KnownDlls`.

Ở góc độ phòng thủ, giám sát trực tiếp các chuyển đổi quyền này ở **tầng nhân** (qua sự kiện ETW-TI `ALLOCVM` / `PROTECTVM`, kiểm tra trang riêng trong Working Set của `ntdll.dll`, và xác minh địa chỉ khởi chạy luồng có nằm trong vùng nhớ gắn với file PE trên đĩa hay không) là tuyến phòng vệ cốt lõi.

---

## Liên kết liên quan
- [[Hell's Gate]]
- [[NTDLL Unhooking]]
- [[Windows System Calls and Direct Syscalls]]
- [[User-Mode API Hooking and Inline Hooking]]
- [[Windows x64 Calling Convention and Syscall ABI]]
- [[Windows Section Objects, File Mapping, and KnownDlls]]

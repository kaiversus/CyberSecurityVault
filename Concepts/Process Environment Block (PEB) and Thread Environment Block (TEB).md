---
title: "Process Environment Block (PEB) and Thread Environment Block (TEB)"
aliases:
  - PEB
  - TEB
  - PEB_LDR_DATA
  - InMemoryOrderModuleList
  - LDR_DATA_TABLE_ENTRY
  - CONTAINING_RECORD
  - PEB Traversal
tags:
  - cyber-security
  - windows-internals
  - memory-structures
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Hell's Gate]]"
  - "[[NTDLL Unhooking]]"
  - "[[Portable Executable (PE) Format and Export Address Table (EAT)]]"
  - "[[API Hashing and the djb2 Algorithm]]"
---

# Process Environment Block (PEB) và Thread Environment Block (TEB)

> [!abstract] Định nghĩa
> **Thread Environment Block (TEB)** (khối môi trường luồng) và **Process Environment Block (PEB)** (khối môi trường tiến trình) là hai cấu trúc dữ liệu hệ thống của Windows được ánh xạ trực tiếp vào không gian địa chỉ user-mode của mọi tiến trình. Chúng chứa các siêu dữ liệu (*metadata*) do nhân hệ điều hành cập nhật về luồng hiện tại, tiến trình sở hữu và toàn bộ các file thực thi/DLL đã nạp — cho phép chương trình (như trong [[Hell's Gate]] hay [[NTDLL Unhooking]]) tự tìm địa chỉ nền (*base address*) của module trong bộ nhớ mà không cần gọi các Win32 API dễ bị giám sát như `GetModuleHandle`.

---

## 1. Hệ phân cấp cấu trúc dữ liệu

Mỗi luồng (*thread*) trong Windows sở hữu một **TEB** riêng biệt, trong khi toàn bộ các luồng thuộc cùng một tiến trình chia sẻ chung một **PEB** duy nhất.

```mermaid
flowchart TD
    GS["Thanh ghi đoạn CPU x64<br/>GS:[0x30] -> TEB<br/>GS:[0x60] -> Con trỏ PEB"] --> TEB["TEB (Thread Environment Block)<br/>Trạng thái riêng từng luồng, LastError, SEH, giới hạn Stack"]
    TEB -- "TEB->ProcessEnvironmentBlock" --> PEB["PEB (Process Environment Block)<br/>ImageBaseAddress, BeingDebugged, Ldr"]
    PEB -- "PEB->Ldr" --> LDR["PEB_LDR_DATA<br/>Các danh sách module đã nạp vào tiến trình"]
    LDR --> List["InMemoryOrderModuleList<br/>(Danh sách liên kết đôi vòng LIST_ENTRY)"]
    List --> E0["Mục 0: File thực thi chính (.exe)<br/>DllBase == PEB->ImageBaseAddress"]
    E0 --> E1["Mục 1: ntdll.dll<br/>(Luôn là DLL đầu tiên được nạp)"]
    E1 --> E2["Mục 2: kernel32.dll / kernelbase.dll ..."]
```

---

## 2. Xác định địa chỉ TEB và PEB qua thanh ghi đoạn (Segment Register)

Để chương trình có thể đọc thông tin cục bộ của luồng chỉ trong một lệnh CPU duy nhất mà không cần chuyển ngữ cảnh vào kernel, Windows dành riêng một thanh ghi đoạn phần cứng trỏ thẳng tới TEB của luồng đang chạy:

| Kiến trúc | Thanh ghi đoạn | Offset tới TEB (tự trỏ) | Offset tới con trỏ PEB | Hàm nội tại MSVC (Compiler Intrinsic) |
| :--- | :--- | :--- | :--- | :--- |
| **x64 (`_WIN64`)** | `GS` | `GS:[0x30]` | `GS:[0x60]` | `__readgsqword(0x60)` (PEB) / `__readgsqword(0x30)` (TEB) |
| **x86 (32-bit)** | `FS` | `FS:[0x18]` | `FS:[0x30]` | `__readfsdword(0x30)` (PEB) / `__readfsdword(0x18)` (TEB) |

> [!warning] Lưu ý phân biệt Offset khi lập trình
> Trên Windows x64, `GS:[0x30]` lưu địa chỉ tuyến tính của chính cấu trúc `TEB`, còn `GS:[0x60]` lưu trực tiếp con trỏ trỏ tới `PEB` (`TEB->ProcessEnvironmentBlock`). Một số mã mẫu lịch sử (bao gồm bản C gốc của Hell's Gate) đặt tên hàm là `RtlGetThreadEnvironmentBlock()` nhưng lại đọc offset `0x60` hoặc ép kiểu qua `<winternl.h>`. Khi cài đặt thực tế, luôn phải đảm bảo offset khớp đúng kiểu cấu trúc đang ép kiểu (`0x30` cho `PTEB`, `0x60` cho `PPEB`) để tránh lỗi truy cập lệch bộ nhớ.

---

## 3. Duyệt `PEB_LDR_DATA` và `InMemoryOrderModuleList`

Bên trong PEB, trường `Ldr` trỏ tới cấu trúc `PEB_LDR_DATA` do trình nạp Windows (`ntdll!Ldr*`) duy trì. Cấu trúc này quản lý mọi module đã ánh xạ vào tiến trình thông qua 3 danh sách liên kết đôi vòng (*circular doubly-linked lists* — `LIST_ENTRY`):
1. `InLoadOrderModuleList` — sắp theo thứ tự nạp ban đầu.
2. `InMemoryOrderModuleList` — sắp theo vị trí bố trí trong bộ nhớ ảo (được khai báo sẵn trong `<winternl.h>`).
3. `InInitializationOrderModuleList` — sắp theo thứ tự hoàn tất khởi tạo `DllMain`.

Mỗi nút trong danh sách nằm nhúng bên trong một cấu trúc **`LDR_DATA_TABLE_ENTRY`** đại diện cho một module, với các trường quan trọng:
- **`InMemoryOrderLinks` (`LIST_ENTRY`)**: Gồm `Flink` (con trỏ tới nút tiếp theo) và `Blink` (con trỏ về nút trước đó).
- **`DllBase` (`PVOID`)**: Địa chỉ nền ảo nơi bắt đầu [[Portable Executable (PE) Format and Export Address Table (EAT)|PE Header]] của module trong bộ nhớ.
- **`FullDllName` / `BaseDllName` (`UNICODE_STRING`)**: Đường dẫn đầy đủ và tên file của module.

### Khôi phục con trỏ cấu trúc cha bằng `CONTAINING_RECORD`

Một điểm đặc trưng rất quan trọng của danh sách liên kết trong nhân Windows là `Flink` **không** trỏ tới byte đầu tiên của `LDR_DATA_TABLE_ENTRY`; nó trỏ vào giữa cấu trúc — chính xác là vào trường `InMemoryOrderLinks`.

Windows xử lý việc này bằng macro **`CONTAINING_RECORD`**:

```cpp
#define CONTAINING_RECORD(address, type, field) \
    ((type *)((PCHAR)(address) - (ULONG_PTR)(&((type *)0)->field)))
```

Hiểu đơn giản: vì `InMemoryOrderLinks` nằm cách đầu cấu trúc `LDR_DATA_TABLE_ENTRY` đúng `0x10` byte trên x64, `CONTAINING_RECORD` trừ lùi đi `0x10` byte từ con trỏ `LIST_ENTRY*` để thu được địa chỉ bắt đầu chính xác của toàn bộ cấu trúc `LDR_DATA_TABLE_ENTRY`.

---

## 4. Vị trí cố định của `ntdll.dll` trong danh sách module

Vì chính `ntdll.dll` chứa trình nạp user-mode (đảm nhiệm việc nạp tất cả các DLL còn lại và thiết lập môi trường tiến trình), Windows **luôn luôn** ánh xạ `ntdll.dll` ngay sau file thực thi chính:

- **Mục 0:** File `.exe` đang chạy (`pLdrDataEntry->DllBase == pCurrentPeb->ImageBaseAddress`).
- **Mục 1:** **`ntdll.dll`**.

Nhờ tính tất định này, cả [[Hell's Gate]] lẫn [[NTDLL Unhooking]] đều có thể tìm địa chỉ nền của `ntdll.dll` mà thậm chí không cần so sánh chuỗi tên file, thông qua một trong hai cách:

1. **Duyệt vòng lặp bằng `CONTAINING_RECORD`:** Đi dọc `InMemoryOrderModuleList` và chọn mục hợp lệ đầu tiên có `DllBase` khác rỗng và khác `PEB->ImageBaseAddress`.
2. **Lối tắt tính trực tiếp con trỏ trên x64 (`Flink->Flink - 0x10`):** Vì `InMemoryOrderModuleList.Flink` là Mục 0 (`.exe`) và `Flink->Flink` là Mục 1 (`ntdll.dll`), các đoạn mã C cấp thấp (như bước lấy địa chỉ `ntdll.dll` cục bộ trong [[NTDLL Unhooking]]) thường trừ trực tiếp `0x10` byte thay cho `CONTAINING_RECORD`:

```cpp
PVOID FetchLocalNtdllBaseAddress() {
#ifdef _WIN64
    PPEB pPeb = reinterpret_cast<PPEB>(__readgsqword(0x60));
#else
    PPEB pPeb = reinterpret_cast<PPEB>(__readfsdword(0x30));
#endif
    // Flink = Mục 0 (.exe); Flink->Flink = Mục 1 (ntdll.dll)
    // Trừ 0x10 (kích thước 1 LIST_ENTRY trên x64) để quay về đầu LDR_DATA_TABLE_ENTRY
    auto pLdrEntry = reinterpret_cast<PLDR_DATA_TABLE_ENTRY>(
        reinterpret_cast<PBYTE>(pPeb->Ldr->InMemoryOrderModuleList.Flink->Flink) - 0x10
    );
    return pLdrEntry->DllBase;
}
```

*(Ở đây, `0x10` bằng kích thước 16 byte của trường `InLoadOrderLinks` gồm 2 con trỏ 8-byte nằm ngay phía trước `InMemoryOrderLinks` trong cấu trúc `LDR_DATA_TABLE_ENTRY` đầy đủ trên x64.)*

---

## 5. Góc nhìn phân tích và phòng thủ

- **Lý do các kỹ thuật hệ thống ưu tiên PEB Traversal:** Gọi `GetModuleHandleA("ntdll.dll")` phải đi qua `kernel32.dll` / `kernelbase.dll`, để lại dấu vết trong Import Address Table (IAT) và có thể đi qua API bị giám sát. Đọc trực tiếp từ PEB chỉ thao tác thuần túy trên vùng nhớ user-mode thuộc chính tiến trình đó.
- **Bối cảnh điều tra số (Forensics):** Dù bản thân thao tác đọc PEB không tạo sự kiện kernel, các nhà phân tích dịch ngược luôn xem mẫu lệnh đọc `GS:[0x60]` kết hợp với tự phân tích [[Portable Executable (PE) Format and Export Address Table (EAT)|EAT]] hoặc PE section là dấu hiệu hành vi đặc trưng của Position-Independent Code (PIC), custom loader, [[NTDLL Unhooking]], và các bộ phân giải syscall động.

---

## Liên kết liên quan
- [[Hell's Gate]]
- [[NTDLL Unhooking]]
- [[Portable Executable (PE) Format and Export Address Table (EAT)]]
- [[API Hashing and the djb2 Algorithm]]

---
title: "Name Mangling, extern C, and MASM Integration"
aliases:
  - Name Mangling
  - extern C
  - MASM
  - Microsoft Macro Assembler
  - Symbol Decoration
tags:
  - cyber-security
  - systems-programming
  - cpp
  - assembly
  - compilers
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Hell's Gate]]"
  - "[[DLL Sideloading and DLL Proxying]]"
  - "[[Windows x64 Calling Convention and Syscall ABI]]"
  - "[[Windows System Calls and Direct Syscalls]]"
  - "[[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files]]"
---

# Name Mangling, `extern "C"`, và tích hợp MASM

> [!abstract] Định nghĩa
> Khi kết hợp mã C++ hiện đại với mã hợp ngữ x64 cấp thấp (chẳng hạn các stub `HellsGate` và `HellDescent` trong [[Hell's Gate]]), lập trình viên phải nối liền hai bộ công cụ biên dịch khác nhau: **trình biên dịch C++ (MSVC)** và **trình hợp dịch Microsoft Macro Assembler (MASM)**. Hiểu rõ cơ chế **Name Mangling** (biến đổi/trang trí tên hàm trong C++), chỉ thị liên kết **`extern "C"`**, và quy trình tích hợp MASM là điều bắt buộc để tránh lỗi liên kết (*linker errors*) và giữ đúng quy ước gọi hàm (*ABI compatibility*).

---

## 1. Name Mangling (Symbol Decoration) trong C++

Khác với ngôn ngữ C, C++ hỗ trợ **function overloading** (nạp chồng hàm — nhiều hàm trùng tên nhưng khác kiểu tham số, ví dụ `void Foo(int)` và `void Foo(double)`), cùng với `namespace`, `class` và `template`. Vì trình liên kết (*linker*) truyền thống chỉ phân giải ký hiệu (*symbol*) theo từng chuỗi tên phẳng duy nhất, trình biên dịch C++ phải mã hóa thêm thông tin kiểu tham số, kiểu trả về, namespace và quy ước gọi hàm trực tiếp vào tên ký hiệu bên trong file đối tượng (`.obj`). Cơ chế này gọi là **Name Mangling** (MSVC gọi là *Name Decoration*).

### Ví dụ biến đổi tên ký hiệu

| Khai báo trong mã nguồn | Ký hiệu chuẩn C (không mangle) | Ví dụ ký hiệu bị Mangle trong C++ (Itanium / MSVC) |
| :--- | :--- | :--- |
| `VOID HellsGate(WORD)` | `HellsGate` | `_Z9HellsGatet` (GCC/Clang) / `?HellsGate@@YAXG@Z` (MSVC) |
| `NTSTATUS HellDescent(...)` | `HellDescent` | `_Z11HellDescentz` (GCC/Clang) / `?HellDescent@@YAJZZ` (MSVC) |

### Vì sao Name Mangling gây lỗi khi liên kết với Assembly?
Trình hợp dịch như **MASM (`ml64.exe`)** không có khái niệm về hệ thống kiểu hay nạp chồng hàm của C++. Khi file `hellsgate.asm` định nghĩa `HellsGate PROC`, file `.obj` sinh ra sẽ xuất đúng ký hiệu nguyên bản là `HellsGate`. Nếu file `.cpp` khai báo `VOID HellsGate(WORD wSystemCall);` mà không tắt Name Mangling, trình biên dịch C++ sẽ đi tìm ký hiệu `?HellsGate@@YAXG@Z`, dẫn tới lỗi liên kết kinh điển: **`LNK2019: unresolved external symbol`**.

---

## 2. Vô hiệu hóa Name Mangling bằng `extern "C"`

Khai báo các hàm viết bằng hợp ngữ kèm tiền tố **`extern "C"`** báo cho trình biên dịch C++ sử dụng chuẩn liên kết của ngôn ngữ C (giữ nguyên tên gốc, không mangle):

```cpp
extern "C" VOID HellsGate(WORD wSystemCall);
extern "C" NTSTATUS HellDescent(...);
```

Nhờ đó, tên ký hiệu mà file `.cpp` yêu cầu (`HellsGate` và `HellDescent`) sẽ khớp chính xác tuyệt đối với tên thủ tục mà MASM xuất ra trong file `.obj`.

> [!info] Khác biệt dấu gạch dưới (`_`) giữa x64 và x86
> Trên Windows 32-bit (x86) cũ, chuẩn liên kết C (`__cdecl`) tự thêm một dấu gạch dưới ở đầu tên hàm (`_HellsGate`). Trên **Windows 64-bit (x64)**, chuẩn [[Windows x64 Calling Convention and Syscall ABI|x64 ABI]] thống nhất đã loại bỏ dấu gạch dưới đầu tên, vì vậy tên khai báo với `extern "C"` khớp nguyên văn với tên `PROC` trong MASM.

> [!tip] Vai trò của `extern "C"` khi xuất hàm trong DLL (Export)
> Ràng buộc Name Mangling tương tự cũng áp dụng khi viết DLL tùy biến hoặc Proxy DLL bằng C++ (xem [[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files]] và [[DLL Sideloading and DLL Proxying]]). Nếu chỉ gắn `__declspec(dllexport)` cho một hàm C++, trình biên dịch sẽ ghi tên đã bị mangle (ví dụ `?DWriteCreateFactory@@YAJ...`) vào Export Address Table của DLL, khiến chương trình chủ tìm tên C gốc bị thất bại. Kết hợp **`extern "C" __declspec(dllexport)`** — hoặc khai báo trong file Module-Definition (`.def`) — đảm bảo tên hàm xuất ra khớp chính xác với yêu cầu của tiến trình gọi.

---

## 3. Tích hợp Microsoft Macro Assembler (MASM) trong Visual Studio

Dù MSVC từng hỗ trợ viết hợp ngữ nhúng trực tiếp (`__asm { ... }`) trên mục tiêu x86 32-bit, **MSVC cấm hoàn toàn inline assembly khi biên dịch x64 C/C++**. Do đó, các đoạn mã hệ thống x64 cần thực thi những lệnh CPU không có sẵn compiler intrinsic — điển hình nhất là lệnh `syscall` — bắt buộc phải đặt trong một file `.asm` tách biệt và biên dịch bằng **MASM (`ml64.exe`)**.

### Các chỉ thị (Directives) MASM cốt lõi trong Syscall Stub
- **`.data`**: Khai báo vùng dữ liệu toàn cục có thể ghi (nằm trong section `.data` của file PE, ví dụ `wSystemCall DWORD 0h`).
- **`.code`**: Đánh dấu vùng chứa mã lệnh thực thi (nằm trong section `.text`).
- **`<Name> PROC` / `<Name> ENDP`**: Định nghĩa một thủ tục (*procedure*) có tên hiển thị với trình liên kết.
- **`end`**: Đánh dấu kết thúc đơn vị biên dịch hợp ngữ.

### Cấu hình quy trình Build trong Visual Studio (x64)
Để biên dịch và liên kết file `.asm` chung với file `.cpp` trong Visual Studio:
1. Bật **MASM Build Customizations**: *Project -> Build Dependencies -> Build Customizations -> chọn `masm (.targets, .props)`*.
2. Đặt thuộc tính **Item Type** của file `.asm` thành **Microsoft Macro Assembler** (nếu để mặc định *C/C++ Compiler*, quá trình build sẽ báo lỗi cú pháp hoặc thiếu symbol).
3. Chỉ biên dịch cho kiến trúc **x64**, vì kiến trúc x86 dùng bộ thanh ghi (`EAX`/`EDX`), thanh ghi đoạn (`FS:[0x30]`) và cơ chế gọi hệ thống (`sysenter`/`int 2Eh`) hoàn toàn khác.

---

## 4. Các mẫu viết mã hệ thống trong C++ hiện đại

Khi chuyển đổi mã nguồn Windows Internals viết bằng C cổ điển (như bài viết gốc của Hell's Gate) sang C++ hiện đại, một số cú pháp giúp mã an toàn kiểu dữ liệu và dễ kiểm toán hơn mà không sinh thêm chi phí thực thi (*zero runtime overhead*):

| Cú pháp C cổ điển | C++ hiện đại tương đương | Lý do kỹ thuật |
| :--- | :--- | :--- |
| `(PIMAGE_DOS_HEADER)pBase` | `reinterpret_cast<PIMAGE_DOS_HEADER>(pBase)` | Làm nổi bật các phép ép kiểu con trỏ cấp thấp để dễ rà soát khi kiểm toán mã. |
| `#define HASH 0xf5bd...` | `constexpr DWORD64 HASH = 0xf5bd...;` | Có kiểu dữ liệu chặt chẽ và phạm vi rõ ràng, vẫn là hằng số biên dịch thuần túy. |
| `typedef NTSTATUS (NTAPI *fn)(...);` | `using fn = NTSTATUS(NTAPI*)(...);` | Cú pháp định nghĩa con trỏ hàm đọc thuận chiều từ trái sang phải, trực quan hơn. |
| `typedef struct _X { ... } X;` | `struct X { ... };` | Trong C++, tên `struct` tự động nằm trong không gian tên kiểu mà không cần `typedef`. |
| `NULL` | `nullptr` | Hằng con trỏ rỗng có kiểu rõ ràng (`std::nullptr_t`), tránh nhập nhằng với số nguyên `0`. |
| Hàm callback luồng tĩnh riêng biệt | Lambda không capture `[](LPVOID) -> DWORD { ... }` | Lambda không capture tự động chuyển đổi sang con trỏ hàm C chuẩn (`LPTHREAD_START_ROUTINE`). |

---

## Liên kết liên quan
- [[Hell's Gate]]
- [[DLL Sideloading and DLL Proxying]]
- [[Windows x64 Calling Convention and Syscall ABI]]
- [[Windows System Calls and Direct Syscalls]]
- [[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files]]

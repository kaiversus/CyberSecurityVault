---
title: "Windows DLL Search Order and SafeDllSearchMode"
aliases:
  - DLL Search Order
  - SafeDllSearchMode
  - DLL Search Order Hijacking
  - Procmon
  - Process Monitor
  - CWDIllegalInDllSearch
tags:
  - cyber-security
  - windows-internals
  - dll-loading
  - os-architecture
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[DLL Sideloading and DLL Proxying]]"
  - "[[Windows Section Objects, File Mapping, and KnownDlls]]"
  - "[[Portable Executable (PE) Format and Export Address Table (EAT)]]"
  - "[[DLL Loader Lock and DllMain Constraints]]"
---

# Windows DLL Search Order và cơ chế `SafeDllSearchMode`

> [!abstract] Định nghĩa
> Khi một file thực thi trên Windows nhập một Dynamic Link Library (DLL) chỉ bằng tên file (không ghi đường dẫn tuyệt đối) — thông qua [[Portable Executable (PE) Format and Export Address Table (EAT)|Import Address Table (IAT)]] hoặc gọi `LoadLibrary("example.dll")` — trình nạp Windows (`ntdll!LdrLoadDll`) sẽ dò tìm tệp theo một trình tự thư mục cố định gọi là **Windows DLL Search Order**. Dù chế độ **`SafeDllSearchMode`** (bật mặc định từ Windows 10) đã hạ thứ tự ưu tiên của *Current Working Directory (CWD)* xuống thấp, **thư mục chứa chính file `.exe` đang chạy** vẫn đứng trước `C:\Windows\System32`, tạo ra cơ chế nền tảng cho [[DLL Sideloading and DLL Proxying]].

---

## 1. Các bước kiểm tra trước khi dò thư mục (Pre-Search Checks)

Trước khi tìm trên ổ đĩa theo DLL Search Order, trình nạp Windows luôn kiểm tra 3 cơ chế có độ ưu tiên cao hơn:

1. **Module đã nạp sẵn trong bộ nhớ:** Nếu DLL cùng tên đã tồn tại trong danh sách `PEB->Ldr`, Windows chỉ tăng bộ đếm tham chiếu và dùng lại module đó.
2. **API Sets và Side-by-Side (SxS) Manifests:** Các tên DLL ảo (như `api-ms-win-core-*.dll`) được chuyển hướng qua bảng API Set Schema; các thư viện khai báo trong application manifest được lấy từ `%SystemRoot%\WinSxS`.
3. **Thư mục nhân `\KnownDlls`:** Nếu tên DLL nằm trong danh sách **`\KnownDlls`** (xem [[Windows Section Objects, File Mapping, and KnownDlls]]), hệ điều hành ánh xạ thẳng từ Section Object đã nạp sẵn lúc khởi động — **bỏ qua hoàn toàn bước tìm kiếm trên ổ đĩa**.

> [!info] Vì sao không thể sideload các DLL lõi của hệ thống?
> Vì `ntdll.dll`, `kernel32.dll`, `user32.dll`, `advapi32.dll`... nằm trong `\KnownDlls` và được phân giải ngay từ Bước 3 trước khi dò thư mục ứng dụng, việc đặt một file `kernel32.dll` giả cạnh file `.exe` hoàn toàn vô tác dụng. Chỉ các DLL **không thuộc `\KnownDlls`** (như `DWrite.dll`, `libcurl.dll`, `version.dll`, `msdtctm.dll`) mới đi qua trình tự dò thư mục bên dưới.

---

## 2. Thứ tự dò tìm chuẩn và tác động của `SafeDllSearchMode`

Nếu DLL không nằm trong các bước kiểm tra ưu tiên ở trên, Windows chạy trình tự tìm kiếm chuẩn chịu sự điều khiển của khóa Registry:

```text
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\SafeDllSearchMode
```

Trên Windows 10, Windows 11 và Windows Server hiện đại, **`SafeDllSearchMode` được bật (`1`) theo mặc định**.

```mermaid
flowchart TD
    Pre["Kiểm tra ưu tiên trước khi dò đĩa:<br/>1. Đã nạp sẵn trong RAM<br/>2. API Sets / SxS Manifests<br/>3. Thư mục nhân \KnownDlls"] --> Step1
    Step1["1. Thư mục chứa file .exe đang chạy<br/>(Application Load Directory)"] -- "Không tìm thấy (NAME NOT FOUND)" --> Step2
    Step2["2. Thư mục hệ thống<br/>(C:\Windows\System32)"] -- "Không tìm thấy" --> Step3
    Step3["3. Thư mục hệ thống 16-bit<br/>(C:\Windows\System)"] -- "Không tìm thấy" --> Step4
    Step4["4. Thư mục Windows<br/>(C:\Windows)"] -- "Không tìm thấy" --> Step5
    Step5["5. Thư mục làm việc hiện tại (CWD)<br/>(Bị đẩy xuống đây nhờ SafeDllSearchMode)"] -- "Không tìm thấy" --> Step6
    Step6["6. Các thư mục trong biến môi trường %PATH%"]
```

### Phân biệt quan trọng: Application Directory vs. Current Working Directory

| Thứ tự ưu tiên | `SafeDllSearchMode = 1` *(Mặc định)* | `SafeDllSearchMode = 0` *(Cũ)* |
| :---: | :--- | :--- |
| **1** | **Thư mục chứa file `.exe` (Application Directory)** | **Thư mục chứa file `.exe` (Application Directory)** |
| **2** | `C:\Windows\System32` | Thư mục làm việc hiện tại (CWD) |
| **3** | `C:\Windows\System` | `C:\Windows\System32` |
| **4** | `C:\Windows` | `C:\Windows\System` |
| **5** | Thư mục làm việc hiện tại (CWD) | `C:\Windows` |
| **6** | Các thư mục trong `%PATH%` | Các thư mục trong `%PATH%` |

Điểm cốt lõi cần lưu ý: **`SafeDllSearchMode` chỉ chống chiếm quyền từ Current Working Directory (ví dụ chạy công cụ hệ thống khi đang đứng ở thư mục Downloads), chứ KHÔNG chặn tìm kiếm ở thư mục chứa file `.exe`.** Vì ứng dụng hợp lệ vốn cần đặt các DLL riêng đi kèm file `.exe`, Vị trí 1 luôn là thư mục ứng dụng. Do đó, khi một file `.exe` có chữ ký nằm trong thư mục người dùng ghi được gọi nạp một DLL không thuộc `\KnownDlls` (vd: `DWrite.dll`), Windows luôn tìm tại thư mục của `.exe` **trước khi** lùi về `C:\Windows\System32`.

---

## 3. Kiểm toán hành vi tìm DLL bằng Process Monitor (Procmon)

Các kỹ sư bảo mật và lập trình viên dùng **Sysinternals Process Monitor (Procmon)** để phát hiện những lần tìm DLL cục bộ bị thiếu:

1. Thiết lập bộ lọc (*Filter*) trong Procmon:
   - `Process Name` **is** `<TargetApp.exe>` -> **Include**
   - `Operation` **is** `CreateFile` -> **Include**
   - `Path` **ends with** `.dll` -> **Include**
   - `Result` **is** `NAME NOT FOUND` -> **Include**
2. Khởi chạy ứng dụng mục tiêu và quan sát các dòng `NAME NOT FOUND` nằm trong thư mục ứng dụng (ví dụ `C:\Apps\OpenHardwareMonitor\DWrite.dll -> NAME NOT FOUND` ngay trước khi nạp thành công từ `C:\Windows\System32\DWrite.dll`).
3. Mỗi cặp sự kiện như vậy chứng tỏ ứng dụng đang tìm một DLL ngoài `\KnownDlls` mà không khóa chặt đường dẫn tìm kiếm vào `System32`.

---

## 4. Biện pháp lập trình an toàn và Hardening hệ thống

Lập trình viên và quản trị viên có thể loại bỏ hoàn toàn rủi ro dò tìm sai DLL bằng các API và chính sách chính thức của Microsoft:

```cpp
// Cách lập trình an toàn trong C++ để ngăn ứng dụng nạp nhầm DLL từ thư mục cục bộ
#include <windows.h>

void ConfigureSecureDllLoading() {
    // 1. Khóa mặc định mọi lệnh nạp DLL động chỉ tìm trong C:\Windows\System32
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

    // 2. Khi nạp một DLL hệ thống cụ thể (vd: DWrite.dll), chỉ định cờ tường minh
    HMODULE hDWrite = LoadLibraryExW(
        L"DWrite.dll",
        nullptr,
        LOAD_LIBRARY_SEARCH_SYSTEM32
    );
    (void)hDWrite;
}
```

- **Chặn CWD ở mức toàn hệ thống:** Cấu hình giá trị Registry **`CWDIllegalInDllSearch`** tại `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager` để loại bỏ hoàn toàn Current Working Directory khỏi thứ tự tìm kiếm.
- **Kiểm soát thực thi DLL:** Bật **Windows Defender Application Control (WDAC)** hoặc **AppLocker DLL Rules** để ngăn chặn nạp các DLL không có chữ ký hợp lệ nằm trong thư mục người dùng ghi được.

---

## Liên kết liên quan
- [[DLL Sideloading and DLL Proxying]]
- [[Windows Section Objects, File Mapping, and KnownDlls]]
- [[Portable Executable (PE) Format and Export Address Table (EAT)]]
- [[DLL Loader Lock and DllMain Constraints]]

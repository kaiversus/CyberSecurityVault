---
title: "Windows DLL Search Order"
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
  - "[[MFC Satellite DLLs]]"
  - "[[KnownDlls]]"
  - "[[Portable Executable (PE) Format]]"
  - "[[DLL Loader Lock (LdrpLoaderLock)]]"
  - "[[Windows Component Object Model (COM)]]"
---

# Windows DLL Search Order

> [!abstract] Định nghĩa
> Khi một file thực thi trên Windows nhập một Dynamic Link Library (DLL) chỉ bằng tên file (không có đường dẫn tuyệt đối) — thông qua [[Portable Executable (PE) Format|IAT]] hoặc `LoadLibrary("example.dll")` — trình nạp Windows (`ntdll!LdrLoadDll`) dò tìm tệp theo một trình tự thư mục cố định gọi là **Windows DLL Search Order**. Dù chế độ **`SafeDllSearchMode`** (bật mặc định từ Windows 10) đẩy *Current Working Directory (CWD)* xuống sau `System32`, **thư mục chứa chính file `.exe`** vẫn đứng ở Vị trí số 1 — tạo ra cơ chế nền tảng cho [[DLL Sideloading and DLL Proxying]].

---

## 1. Ba bước kiểm tra ưu tiên trước khi dò ổ đĩa (Pre-Search Checks)

1. **Module đã nạp sẵn trong RAM:** Nếu DLL cùng tên đã có trong `PEB->Ldr`, Windows tăng bộ đếm tham chiếu và tái sử dụng.
2. **API Sets và Side-by-Side (SxS) Manifests:** Tên DLL ảo (`api-ms-win-core-*.dll`) chuyển hướng qua API Set Schema; thư viện manifest lấy từ `%SystemRoot%\WinSxS`.
3. **Thư mục nhân [[KnownDlls|`\KnownDlls`]]:** Các DLL lõi (`ntdll.dll`, `kernel32.dll`, `user32.dll`, `advapi32.dll`...) được ánh xạ thẳng từ Section Object dựng sẵn lúc khởi động — **bỏ qua hoàn toàn tìm kiếm đĩa** nên không thể bị sideload từ thư mục ứng dụng.

---

## 2. Thứ tự dò tìm chuẩn và `SafeDllSearchMode`

Khóa Registry điều khiển: `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\SafeDllSearchMode` (mặc định **`1`** trên Windows 10/11/Server).

```mermaid
flowchart TD
    Pre["Kiểm tra ưu tiên trước khi dò đĩa:<br/>1. Đã nạp sẵn trong RAM<br/>2. API Sets / SxS Manifests<br/>3. Thư mục nhân \KnownDlls"] --> Step1
    Step1["1. Thư mục chứa file .exe đang chạy<br/>(Application Load Directory)"] -- "NAME NOT FOUND" --> Step2
    Step2["2. C:\Windows\System32"] -- "Không tìm thấy" --> Step3
    Step3["3. C:\Windows\System (16-bit)"] -- "Không tìm thấy" --> Step4
    Step4["4. C:\Windows"] -- "Không tìm thấy" --> Step5
    Step5["5. Current Working Directory (CWD)<br/>(Bị đẩy xuống đây nhờ SafeDllSearchMode)"] -- "Không tìm thấy" --> Step6
    Step6["6. Các thư mục trong biến %PATH%"]
```

| Thứ tự | `SafeDllSearchMode = 1` *(Mặc định)* | `SafeDllSearchMode = 0` *(Cũ)* |
| :---: | :--- | :--- |
| **1** | **Thư mục chứa file `.exe` (Application Directory)** | **Thư mục chứa file `.exe` (Application Directory)** |
| **2** | `C:\Windows\System32` | Current Working Directory (CWD) |
| **3** | `C:\Windows\System` | `C:\Windows\System32` |
| **4** | `C:\Windows` | `C:\Windows\System` |
| **5** | Current Working Directory (CWD) | `C:\Windows` |
| **6** | `%PATH%` | `%PATH%` |

---

## 3. Kiểm toán bằng Process Monitor (Procmon) và Hardening

- **Lọc Procmon:** `Process Name == <TargetApp.exe>`, `Operation == CreateFile`, `Path ends with .dll`, `Result == NAME NOT FOUND`. Các lần dò thất bại trong thư mục cục bộ ngay trước khi nạp thành công từ `C:\Windows\System32\*.dll` chỉ ra phụ thuộc có thể sideload.
- **Lập trình an toàn:** Gọi `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` và truyền `LOAD_LIBRARY_SEARCH_SYSTEM32` vào `LoadLibraryExW`:

```cpp
#include <windows.h>

void ConfigureSecureDllLoading() {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    HMODULE hDWrite = LoadLibraryExW(L"DWrite.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    (void)hDWrite;
}
```

- **Hardening mức OS:** Bật **`CWDIllegalInDllSearch`** trong Registry và triển khai **WDAC / AppLocker DLL Rules** để xác thực chữ ký số cho cả tệp `.dll`.

---

## Liên kết liên quan
- [[DLL Sideloading and DLL Proxying]]
- [[MFC Satellite DLLs]]
- [[KnownDlls]]
- [[Portable Executable (PE) Format]]
- [[DLL Loader Lock (LdrpLoaderLock)]]
- [[Windows Component Object Model (COM)]]

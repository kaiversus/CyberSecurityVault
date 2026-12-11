---
title: "Windows Component Object Model (COM)"
aliases:
  - COM
  - Component Object Model
  - CLSID
  - IID
  - ProgID
  - InprocServer32
  - ADODB.Stream
  - CLSID_ShellWindows
  - CLSID_WbemLocator
  - StdRegProv
tags:
  - cyber-security
  - windows-internals
  - com
  - edr-telemetry
  - concept-note
type: concept
created: 2026-12-10
related:
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
  - "[[COM Surrogate (dllhost.exe)]]"
  - "[[COM Callable Wrapper (CCW)]]"
  - "[[Windows DLL Search Order]]"
---

# Windows Component Object Model (COM)

> [!abstract] Định nghĩa
> **Component Object Model (COM)** là chuẩn giao tiếp nhị phân nền tảng của Microsoft cho phép các thành phần viết bằng nhiều ngôn ngữ khác nhau (C/C++, VBScript, .NET) tương tác trong cùng tiến trình hoặc xuyên tiến trình thông qua các giao diện (*interfaces*) chuẩn hóa và định danh GUID (**CLSID / IID**). Ngoài vai trò nền tảng của Windows Shell và WMI, hệ thống COM thường bị lạm dụng để **duy trì quyền truy cập (COM Hijacking)** và **ủy quyền hành vi sang tiến trình hệ thống đáng tin cậy** (`WmiPrvSE.exe`, `explorer.exe`) nhằm làm mờ nguồn gốc tiến trình (*process attribution*).

---

## 1. Định danh COM và Thứ tự tra cứu Registry (`HKCU > HKLM`)

- **CLSID (*Class Identifier*):** GUID 128-bit định danh lớp COM (vd: `{00000566-0000-0010-8000-00AA006D2EA4}` là `ADODB.Stream`).
- **IID (*Interface Identifier*):** GUID định danh giao diện vtable (vd: `IShellWindows`, `IWbemServices`).
- **ProgID (*Programmatic Identifier*):** Tên dễ đọc ánh xạ sang CLSID (vd: `"ADODB.Stream"`, `"WinHttp.WinHttpRequest.5.1"`).
- **`InprocServer32`:** Khóa con dưới `{CLSID}` chỉ đường dẫn DLL nạp vào tiến trình cùng `ThreadingModel` (`Apartment`, `Free`, `Both`).

### Ưu tiên `HKCU` trước `HKLM`
Khóa `HKEY_CLASSES_ROOT` (**HKCR**) thực chất là góc nhìn gộp ảo (*merged view*) của hai hive:
1. **`HKEY_CURRENT_USER\Software\Classes`** *(ưu tiên cao hơn — không cần quyền Administrator)*
2. **`HKEY_LOCAL_MACHINE\Software\Classes`** *(mặc định toàn máy)*

Khi gọi `CoCreateInstance(CLSID, ...)`, Windows COM Runtime luôn tra **`HKCU\Software\Classes\CLSID` trước** rồi mới lùi về `HKLM`. Trong [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]], loader tận dụng quy tắc này để **nhân bản (*replicate*) khóa `ADODB.Stream`** từ `HKCR`/`HKLM` sang `HKCU` nhằm tránh các luật giám sát chỉ theo dõi hive toàn máy.

---

## 2. Ủy quyền hành vi qua COM (COM Process Offloading)

Các đối tượng COM dựng sẵn của Windows cho phép tiến trình gọi đẩy các thao tác nhạy cảm (sửa Registry, tạo thư mục, ghi tệp) sang tiến trình hệ thống hợp lệ thông qua RPC:

| Đối tượng COM & CLSID | Tiến trình thực thi thực tế | Cơ chế hoạt động trong Kazuar v3 |
| :--- | :--- | :--- |
| **`CLSID_WbemLocator`** `{4590f811-1d3a-11d0-891f-00aa004b2e24}` + **`CLSID_WbemContext`** `{674B6698-EE92-11D0-AD71-00C04FD8FDFF}` | `svchost.exe -> WmiPrvSE.exe` | Kết nối `IWbemServices`, đặt `__ProviderArchitecture = 64` & `__RequiredArchitecture = 64` (tránh WOW64 Registry Redirector), gọi `StdRegProv` (`GetStringValue`, `CreateKey`, `SetStringValue`) để sao chép `ADODB.Stream` và đăng ký 3 COM CLSID mới. |
| **`CLSID_ShellWindows`** `{9BA05972-F6A8-11CF-A442-00A0C90A8F39}` | `explorer.exe` (qua RPC) | Bám cửa sổ File Explorer đang mở qua chuỗi `IShellWindows.Item(0)` -> `IWebBrowser2.Document` -> `IShellFolderViewDual3.Application` -> `IShellDispatch6.NameSpace("C:\\")` -> `Folder3.NewFolder(...)` để tạo thư mục `C:\ProgramData\WindowsSupport\Packages\Drivers\`. |
| **`ADODB.Stream`** `{00000566-0000-0010-8000-00AA006D2EA4}` | Trong tiến trình gọi qua `msado15.dll` | Đặt `Type = 1` (binary), `Mode = 3` (R/W), gọi `Open()` -> `Write()` -> `SaveToFile()` -> `Close()` để ghi tệp xuống đĩa mà không gọi trực tiếp `CreateFileW`/`WriteFile` trong thân loader. |

---

## 3. Góc nhìn phòng thủ và Phát hiện (Detection Engineering)

- **Phát hiện nhân bản & chiếm quyền COM trong `HKCU` (Sysmon Event ID 12/13):** Cảnh báo ngay khi các CLSID hệ thống chuẩn (như `ADODB.Stream` `{00000566-0000-0010-8000-00AA006D2EA4}`) xuất hiện mới trong `HKCU\Software\Classes\CLSID`.
- **Giám sát WMI `StdRegProv` & RPC:** Theo dõi `WmiPrvSE.exe` ghi trực tiếp vào `Software\Classes\CLSID` và tương quan client gọi RPC thông qua ETW `Microsoft-Windows-WMI-Activity` / `Microsoft-Windows-RPC`.
- **Phân biệt kích hoạt In-Process vs. Out-of-Process:** Xem tiếp [[COM Surrogate (dllhost.exe)]] và [[COM Callable Wrapper (CCW)]] cho trường hợp kích hoạt .NET trong tiến trình tách biệt.

---

## Liên kết liên quan
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]
- [[COM Surrogate (dllhost.exe)]]
- [[COM Callable Wrapper (CCW)]]
- [[Windows DLL Search Order]]

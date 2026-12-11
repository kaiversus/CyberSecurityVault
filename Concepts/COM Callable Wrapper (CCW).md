---
title: "COM Callable Wrapper (CCW)"
aliases:
  - CCW
  - .NET COM Interop
  - ComVisible
  - mscoree.dll
  - Regasm
tags:
  - cyber-security
  - windows-internals
  - com
  - dotnet-internals
  - concept-note
type: concept
created: 2026-12-10
related:
  - "[[Windows Component Object Model (COM)]]"
  - "[[COM Surrogate (dllhost.exe)]]"
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
---

# COM Callable Wrapper (CCW)

> [!abstract] Định nghĩa
> **COM Callable Wrapper (CCW)** là lớp đối tượng trung gian (*memory proxy*) do **.NET Common Language Runtime (CLR)** tự động khởi tạo để cho phép mã gốc chưa quản lý (*unmanaged native C/C++*) giao tiếp và gọi phương thức trên một đối tượng .NET (*managed C#*) thông qua chuẩn [[Windows Component Object Model (COM)|COM]]. CCW phơi bày một bảng hàm ảo **`vtable`** chuẩn COM ra phía native và tự động chuyển đổi kiểu dữ liệu (**marshaling**) giữa hai môi trường thực thi.

---

## 1. Luồng chuyển quyền từ Native C++ sang Managed .NET qua `mscoree.dll`

```mermaid
flowchart TD
    Native["Native Client (C/C++)<br/>Gọi CoCreateInstance(CLSID)"] --> Reg["Windows COM Runtime<br/>Đọc InprocServer32 = mscoree.dll"]
    Reg --> CLR["mscoree.dll khởi tạo .NET CLR (v4.0.30319)<br/>Đọc CodeBase -> Nạp Assembly vào AppDomain"]
    CLR --> CCW["Tạo COM Callable Wrapper (CCW)<br/>Cung cấp vtable COM chuẩn & cơ chế Marshaling"]
    Native -- "Gọi hàm qua vtable / IDispatch" --> CCW
    CCW -- "Chuyển kiểu dữ liệu Unmanaged -> Managed" --> CSharp["Thực thi phương thức .NET [ComVisible(true)]<br/>vd: IbadessasGrvionana.EeseOleAscaUtcent(...)"]
```

### Cấu trúc đăng ký Registry (mô phỏng `Regasm.exe`)
Để một .NET assembly kích hoạt được qua COM mà không cần chạy công cụ `Regasm.exe`, các giá trị dưới `CLSID\{GUID}\InprocServer32` được ghi trực tiếp vào Registry (`HKCU` hoặc `HKLM`):

| Khóa / Giá trị dưới `CLSID\{GUID}` | Giá trị mẫu trong Kazuar v3 | Vai trò kỹ thuật |
| :--- | :--- | :--- |
| `InprocServer32\(Default)` | **`mscoree.dll`** | Chuyển quyền nạp từ Windows Loader sang .NET CLR. |
| `InprocServer32\Assembly` | `IbadessasGrvionana, Version=4.1.448.5131, Culture=neutral, PublicKeyToken=null` | Định danh đầy đủ của .NET assembly. |
| `InprocServer32\Class` | `IbadessasGrvionana` | Tên lớp C# cần khởi tạo. |
| `InprocServer32\CodeBase` | `file:///C:\ProgramData\WindowsSupport\Packages\Drivers\jtjdypzmb.yqg` | Đường dẫn tệp tuyệt đối (cho phép dùng phần mở rộng tùy ý như `.yqg` thay vì `.dll`). |
| `InprocServer32\RuntimeVersion` | `v4.0.30319` | Khóa phiên bản CLR 4.0+ tránh xung đột phiên bản .NET cũ. |
| `InprocServer32\ThreadingModel` | `Both` | Chạy được cả STA lẫn MTA mà không phát sinh overhead marshaling. |

### Khai báo thuộc tính phía mã C#
```csharp
[Guid("13F2FC89-E0C6-40EB-9A8D-945471F6E010")]
[ComVisible(true)]
[ClassInterface(ClassInterfaceType.None)]
public class IbadessasGrvionana { ... }
```
- **`[Guid(...)]`**: Khai báo CLSID gắn với lớp managed.
- **`[ComVisible(true)]`**: Cho phép CLR sinh CCW phơi bày lớp ra thế giới COM.
- **`[ClassInterface(ClassInterfaceType.None)]`**: Không tự sinh interface mặc định, buộc truy cập qua `IDispatch` (*late binding*) hoặc giao diện cài đặt tường minh.

---

## 2. Góc nhìn phòng thủ và Phát hiện

- **Sysmon Event ID 12/13 (Registry):** Phát hiện khóa `InprocServer32 = mscoree.dll` tạo mới trong `HKCU\Software\Classes\CLSID` đi kèm `CodeBase` trỏ tới `C:\ProgramData\`, `%LOCALAPPDATA%` hoặc phần mở rộng tệp không chuẩn (`.yqg`).
- **YARA & Phân tích tĩnh .NET:** Sự kết hợp các metadata `ComVisibleAttribute`, `ClassInterfaceAttribute`, `GuidAttribute` cùng `_CorDllMain` trong tệp kích thước nhỏ (`< 100 KB`) là chỉ dấu đặc trưng của Stage 2 trong [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]].

---

## Liên kết liên quan
- [[Windows Component Object Model (COM)]]
- [[COM Surrogate (dllhost.exe)]]
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]

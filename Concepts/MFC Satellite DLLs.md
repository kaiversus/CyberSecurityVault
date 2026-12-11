---
title: "MFC Satellite DLLs"
aliases:
  - MFC Satellite DLL
  - MFC Satellite DLL Sideloading
  - LOC DLL Sideloading
  - Resource-Only Satellite DLL
  - hpbprndiLOC.dll
tags:
  - cyber-security
  - windows-internals
  - dll-loading
  - pe-format
  - concept-note
type: concept
created: 2026-12-10
related:
  - "[[DLL Sideloading and DLL Proxying]]"
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
  - "[[Windows DLL Search Order]]"
  - "[[DLL Loader Lock (LdrpLoaderLock)]]"
  - "[[LoadLibrary Control Flow Redirection]]"
  - "[[Portable Executable (PE) Format]]"
---

# MFC Satellite DLLs

> [!abstract] Định nghĩa
> **MFC Satellite DLLs** là cơ chế đa ngôn ngữ hóa (*localization*) tích hợp trong thư viện **Microsoft Foundation Class (MFC)** từ Visual Studio .NET 2002 (**MFC 7.0**) đến Visual Studio 2010 (**MFC 10.0**), cho phép ứng dụng tách chuỗi giao diện và tài nguyên sang một DLL riêng theo ngôn ngữ hệ điều hành. Do quy trình nạp dự phòng (*fallback*) của các phiên bản MFC này gọi `LoadLibrary` thông thường mà **không gắn cờ chỉ đọc dữ liệu**, các ứng dụng ký số hợp lệ biên dịch bằng MFC cũ sẽ tự động nạp và **thực thi `DllMain`** của bất kỳ tệp nào mang hậu tố **`LOC.dll`** đặt cùng thư mục — tạo ra biến thể [[DLL Sideloading and DLL Proxying|DLL Sideloading]] không cần proxy bất kỳ hàm export nào.

---

## 1. Cơ chế tìm kiếm tài nguyên đa ngôn ngữ trong MFC 7.0–10.0

```mermaid
flowchart TD
    Start["Ứng dụng MFC có chữ ký số khởi chạy<br/>(vd: hpbprndi.exe — HP Printer Driver Installer)"] --> Step1["1. Tìm DLL theo mã ngôn ngữ người dùng<br/>vd: hpbprndiENU.dll / hpbprndiDEU.dll"]
    Step1 -- "Không tồn tại" --> Step2["2. Tìm DLL theo mã ngôn ngữ hệ thống<br/>(System Default UI Language)"]
    Step2 -- "Không tồn tại" --> Step3["3. Fallback cuối cùng (Last-Resort Lookup)<br/>Tìm tệp mang hậu tố mặc định: <AppName>LOC.dll<br/>(vd: hpbprndiLOC.dll)"]
    Step3 -- "Tìm thấy trong cùng thư mục .exe" --> Load["Gọi LoadLibraryA / LoadLibraryExW<br/>KHÔNG có cờ LOAD_LIBRARY_AS_DATAFILE!"]
    Load --> Exec["Windows Loader tự động thực thi DllMain()<br/>trong tiến trình đã ký số!"]
```

### Nguyên nhân lỗ hổng kiến trúc
1. Bước dự phòng cuối cùng dò tệp `<TenUngDung>LOC.dll` (độc lập với ngôn ngữ hệ điều hành nên hoạt động ổn định trên mọi máy Windows).
2. Lời gọi nạp dùng `LoadLibraryA` / `LoadLibraryExW` thông thường thay vì `LOAD_LIBRARY_AS_DATAFILE` hay `LOAD_LIBRARY_AS_IMAGE_RESOURCE`, khiến Windows Loader kích hoạt ngay `DllMain(DLL_PROCESS_ATTACH)`.
3. Microsoft đã khắc phục cơ chế này từ **Visual Studio 2012 (MFC 11.0)** trở đi, nhưng hàng nghìn tiện ích cài đặt driver cũ có chữ ký hợp lệ vẫn lưu hành rộng rãi.

---

## 2. So sánh với DLL Sideloading cổ điển

| Tiêu chí kỹ thuật | DLL Sideloading cổ điển (vd: `libcurl.dll`, `DWrite.dll`) | MFC Satellite DLL Sideloading (`*LOC.dll`) |
| :--- | :--- | :--- |
| **Cách ứng dụng gọi DLL** | Khai báo trong IAT hoặc gọi `LoadLibrary` + `GetProcAddress`. | MFC runtime tự gọi `LoadLibraryA("<App>LOC.dll")` lúc khởi tạo. |
| **Yêu cầu Proxy Export** | **Bắt buộc** khớp toàn bộ hàm export (hoặc [[DLL Sideloading and DLL Proxying\|DLL Proxying]]). | **Không cần khớp bất kỳ hàm export nào** (bỏ qua EAT hoàn toàn). |
| **Điểm thực thi mã** | Thường đặt trong hàm export (ngoài [[DLL Loader Lock (LdrpLoaderLock)\|Loader Lock]]). | **Bắt buộc khởi phát từ `DllMain`** — cần kỹ thuật như [[LoadLibrary Control Flow Redirection]] để thoát `LdrpLoaderLock`. |
| **Lộ trong IAT của `.exe`** | Thường lộ rõ qua `dumpbin /IMPORTS`. | **Không xuất hiện trong IAT**. |

---

## 3. Góc nhìn phòng thủ và Phát hiện (Detection Engineering)

1. **Giám sát nạp ảnh `*LOC.dll` (Sysmon Event ID 7):** Lọc tiến trình nạp module có tên `<AppName>LOC.dll` từ thư mục người dùng ghi được (`%LOCALAPPDATA%`, `%TEMP%`, `Downloads`, `ProgramData`).
2. **Bất thường cấu trúc PE của "Resource-Only DLL":** Satellite DLL hợp lệ chỉ chứa `.rsrc` và thường có **`AddressOfEntryPoint == 0`** (`/NOENTRY`). Một `*LOC.dll` độc hại luôn có `AddressOfEntryPoint != 0`, section `.text` lớn, nhiều import nhạy cảm (`dbghelp.dll`, `ole32.dll`, `VirtualProtect`) và không có chữ ký số.
3. **Hardening:** Biên dịch lại ứng dụng bằng VS 2012 (MFC 11.0+) hoặc áp dụng luật WDAC/AppLocker chặn các binary ký số cũ dễ bị lợi dụng.

---

## Liên kết liên quan
- [[DLL Sideloading and DLL Proxying]]
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]
- [[Windows DLL Search Order]]
- [[DLL Loader Lock (LdrpLoaderLock)]]
- [[LoadLibrary Control Flow Redirection]]
- [[Portable Executable (PE) Format]]

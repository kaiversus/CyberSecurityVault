---
title: "Microsoft Symbol Server / Winbindex"
aliases:
  - Microsoft Symbol Server
  - Windows Symbol Server
  - Winbindex
  - msdl.microsoft.com
  - WinINet
  - PE Build Metadata
tags:
  - cyber-security
  - windows-internals
  - binary-analysis
  - networking
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[NTDLL Unhooking]]"
  - "[[Portable Executable (PE) Format]]"
  - "[[Windows Section Objects - File Mapping]]"
---

# Microsoft Symbol Server / Winbindex

> [!abstract] Định nghĩa
> **Microsoft Public Symbol Server** (`https://msdl.microsoft.com/download/symbols/`) là kho lưu trữ HTTPS chính thức của Microsoft chứa tệp ký hiệu gỡ lỗi (`.pdb`) và bản gốc tệp PE hệ thống của hầu hết mọi bản build Windows từng phát hành; còn **Winbindex** (*Windows Binaries Index*) là dự án mã nguồn mở lập chỉ mục công khai toàn bộ các binary Windows đó. Mọi DLL chính chủ (như `ntdll.dll`) đều có thể định vị chính xác trên máy chủ Microsoft chỉ từ hai trường siêu dữ liệu trong [[Portable Executable (PE) Format|PE Header]] cục bộ: **`TimeDateStamp`** và **`SizeOfImage`**.

---

## 1. Công thức tạo URL xác định từ PE Build Metadata

| Cấu trúc & Trường PE | Kiểu dữ liệu | Định dạng URL | Vai trò đánh chỉ mục |
| :--- | :--- | :--- | :--- |
| **`IMAGE_FILE_HEADER.TimeDateStamp`** | `DWORD` (32-bit) | 8 ký tự hex in hoa (`%0.8X`) | Dấu thời gian biên dịch (hoặc mã băm *reproducible build*). |
| **`IMAGE_OPTIONAL_HEADER.SizeOfImage`** | `DWORD` (32-bit) | Hex in hoa không có `0x` (`%X`) | Tổng kích thước ảnh PE khi ánh xạ vào bộ nhớ ảo. |

```text
https://msdl.microsoft.com/download/symbols/<TênFile>/<TimeDateStamp><SizeOfImage>/<TênFile>
# Ví dụ: https://msdl.microsoft.com/download/symbols/ntdll.dll/493793EA1F8000/ntdll.dll
```

```cpp
void BuildSymbolServerUrl(PVOID pLocalModuleBase, LPCWSTR wszFileName, LPWSTR wszOutUrl, SIZE_T cchOut) {
    auto pDosHdr = reinterpret_cast<PIMAGE_DOS_HEADER>(pLocalModuleBase);
    auto pNtHdrs = reinterpret_cast<PIMAGE_NT_HEADERS>(
        reinterpret_cast<PBYTE>(pLocalModuleBase) + pDosHdr->e_lfanew
    );
    swprintf_s(
        wszOutUrl, cchOut,
        L"https://msdl.microsoft.com/download/symbols/%s/%0.8X%X/%s",
        wszFileName, pNtHdrs->FileHeader.TimeDateStamp, pNtHdrs->OptionalHeader.SizeOfImage, wszFileName
    );
}
```

Vì `TimeDateStamp` và `SizeOfImage` nằm trong PE Header (`+0x0000`..`+0x0FFF`, không bị chạm tới bởi inline hook trên `.text`), chương trình luôn xác định đúng từng byte bản build trên máy.

---

## 2. Tải tệp qua WinINet (`wininet.dll`) và lưu ý bố cục đĩa

```cpp
#include <windows.h>
#include <wininet.h>
#include <vector>
#pragma comment(lib, "wininet.lib")

bool DownloadBinaryViaWinINet(LPCWSTR wszUrl, std::vector<BYTE>& outBuffer) {
    HINTERNET hInternet = InternetOpenW(L"SymbolInspector/1.0", INTERNET_OPEN_TYPE_PRECONFIG, nullptr, nullptr, 0);
    if (!hInternet) return false;

    HINTERNET hUrl = InternetOpenUrlW(hInternet, wszUrl, nullptr, 0, INTERNET_FLAG_HYPERLINK | INTERNET_FLAG_RELOAD, 0);
    if (!hUrl) { InternetCloseHandle(hInternet); return false; }

    BYTE chunk[4096];
    DWORD dwBytesRead = 0;
    while (InternetReadFile(hUrl, chunk, sizeof(chunk), &dwBytesRead) && dwBytesRead > 0) {
        outBuffer.insert(outBuffer.end(), chunk, chunk + dwBytesRead);
    }
    InternetCloseHandle(hUrl);
    InternetCloseHandle(hInternet);
    return !outBuffer.empty();
}
```

> [!warning] Bố cục tệp thô (Raw Disk Layout)
> Tệp tải từ Symbol Server có bố cục trên đĩa nên `.text` nằm tại `PointerToRawData` (thường `0x400`, đôi khi `0x1000`), không phải mặc định `0x1000` (xem [[Portable Executable (PE) Format]] và [[NTDLL Unhooking]]).

---

## 3. Dấu vết Telemetry và góc nhìn phòng thủ

- **Secondary DLL Cascade:** Dùng WinINet kéo theo chuỗi nạp `wininet.dll`, `winhttp.dll`, `sechost.dll`, `crypt32.dll`, `ws2_32.dll`.
- **Lưu lượng HTTPS bất thường:** Kết nối tới `msdl.microsoft.com/download/symbols/ntdll.dll/...` từ tiến trình không phải công cụ gỡ lỗi (`windbg.exe`, `devenv.exe`, `symchk.exe`) là chỉ dấu cảnh báo rõ ràng trên proxy/EDR.
- Không hoạt động trong mạng cách ly (*air-gapped*).

---

## Liên kết liên quan
- [[NTDLL Unhooking]]
- [[Portable Executable (PE) Format]]
- [[Windows Section Objects - File Mapping]]

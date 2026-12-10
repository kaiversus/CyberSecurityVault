---
title: "DLL Sideloading and DLL Proxying"
aliases:
  - DLL Sideloading
  - DLL Proxying
  - DLL Hijacking
  - Search Order Hijacking
  - Proxy DLL
tags:
  - cyber-security
  - windows-internals
  - dll-loading
  - edr-telemetry
  - research-note
type: technique
created: 2026-12-09
related:
  - "[[Windows DLL Search Order and SafeDllSearchMode]]"
  - "[[DLL Loader Lock and DllMain Constraints]]"
  - "[[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files]]"
  - "[[Portable Executable (PE) Format and Export Address Table (EAT)]]"
  - "[[Windows Section Objects, File Mapping, and KnownDlls]]"
  - "[[Name Mangling, extern C, and MASM Integration]]"
  - "[[Windows x64 Calling Convention and Syscall ABI]]"
---

# DLL Sideloading và DLL Proxying

> [!abstract] Tóm tắt tổng quan
> **DLL Sideloading** (phân loại trong MITRE ATT&CK **T1574.002**) là kỹ thuật nghiên cứu ranh giới tin cậy thực thi trên Windows, dựa trên [[Windows DLL Search Order and SafeDllSearchMode|Windows DLL Search Order]] để khiến một file thực thi hợp lệ, có chữ ký số nạp một Dynamic Link Library tùy biến đặt cùng thư mục ứng dụng thay vì thư viện gốc trong `C:\Windows\System32`. **DLL Proxying** mở rộng kỹ thuật này bằng cách đổi tên DLL gốc và chuyển tiếp toàn bộ các hàm xuất (*exports*) sang DLL gốc đó — kết hợp **Linker Export Forwarding** ở mức hệ điều hành với **Manual Forwarding** tại một hàm đích — giúp ứng dụng chủ vận hành trơn tru 100% mà không bị lỗi hay thoát đột ngột.

---

## 1. Động cơ kiến trúc và nguyên nhân gốc rễ

Trong thực tế, các hệ thống bảo mật điểm cuối thường áp đặt kiểm tra nghiêm ngặt hơn đối với file thực thi chính (`.exe`) — thẩm định chữ ký số Authenticode, độ uy tín và chuỗi tiến trình cha-con — trong khi các thư viện `.dll` được nạp vào bên trong một tiến trình đã có chữ ký số hợp lệ thường nhận mức tin cậy nền cao hơn. **DLL Sideloading** nghiên cứu cách một module tùy biến được nạp vào ranh giới tin cậy của một tiến trình chính chủ đã ký số.

### Vì sao `SafeDllSearchMode` không chặn được DLL Sideloading?

Như đã phân tích trong [[Windows DLL Search Order and SafeDllSearchMode]], Windows bật mặc định **`SafeDllSearchMode`** để đẩy *Current Working Directory (CWD)* xuống sau `C:\Windows\System32`. Tuy nhiên, **thư mục chứa chính file `.exe` đang chạy** vẫn luôn đứng ở **Vị trí số 1** trong trình tự dò hệ thống tệp (ngay sau 3 bước kiểm tra ưu tiên: module đã nạp trong RAM, API Sets/SxS Manifests, và thư mục nhân [[Windows Section Objects, File Mapping, and KnownDlls|`\KnownDlls`]]):

1. Khi một file `.exe` hợp lệ yêu cầu một DLL không thuộc `\KnownDlls` bằng tên ngắn (vd: `DWrite.dll` hay `libcurl.dll`) mà không ghim đường dẫn về `System32`, trình nạp Windows (`ntdll!LdrLoadDll`) luôn dò trong thư mục chứa file `.exe` trước.
2. Thông thường thao tác dò này trả về `NAME NOT FOUND`, sau đó hệ điều hành mới lùi về `C:\Windows\System32` (hoặc nạp bản DLL đi kèm sẵn trong thư mục ứng dụng).
3. Nếu một DLL trùng tên nằm cùng thư mục với file `.exe`, Windows Loader sẽ nạp trực tiếp DLL đó vào không gian địa chỉ của tiến trình có chữ ký.

---

## 2. Quy trình kiểm toán và phát hiện mục tiêu (Auditing Methodology)

Để kiểm toán xem một ứng dụng có phơi bày điểm yếu dò tìm DLL hay không (phục vụ cả hardening phần mềm lẫn nghiên cứu bảo mật), quy trình phân tích gồm 3 bước chuẩn:

```mermaid
flowchart LR
    S1["1. Kiểm toán động hệ thống tệp<br/>Sysinternals Process Monitor (Procmon)<br/>Lọc: CreateFile + *.dll + NAME NOT FOUND"] --> S2["2. Phân tích tĩnh bảng Import<br/>dumpbin /IMPORTS Host.exe<br/>Kiểm tra Import theo Tên hay Ordinal"]
    S2 --> S3["3. Xác minh luồng gọi lúc chạy<br/>Debugger (vd: x64dbg)<br/>Đặt breakpoint vào hàm Export ứng viên<br/>Xác nhận hàm được gọi sau khi nạp xong"]
```

1. **Lọc sự kiện bằng Process Monitor (Procmon):** Cấu hình bộ lọc gồm `Process Name == <target.exe>`, `Operation == CreateFile`, `Path ends with .dll` và `Result == NAME NOT FOUND`. Những lần dò thất bại trong thư mục cục bộ ngay trước khi nạp thành công từ `C:\Windows\System32\*.dll` chỉ ra các phụ thuộc có thể sideload.
2. **Kiểm tra bảng nhập hàm (`dumpbin /IMPORTS`):** Phân tích [[Portable Executable (PE) Format and Export Address Table (EAT)|Import Directory]] để xác định:
   - DLL được nạp tĩnh qua IAT hay nạp động bằng `LoadLibrary`.
   - Những hàm nào được gọi và có hàm nào bị **nhập hoàn toàn theo chỉ số ordinal** hay không (xem [[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files]]).
3. **Xác minh động bằng Debugger (x64dbg):** Gắn trình gỡ lỗi và đặt breakpoint trên các hàm export của DLL ứng viên để chắc chắn hàm nào thực sự được ứng dụng chủ gọi *sau khi* tiến trình đã khởi tạo xong và thoát khỏi [[DLL Loader Lock and DllMain Constraints|DLL Loader Lock]].

---

## 3. Ràng buộc kỹ thuật và phân loại Case Study

### 3.1 Tránh chạy logic phức tạp trong `DllMain` (Loader Lock)

Đặt mã xử lý nặng, chờ đồng bộ hoặc gọi thêm `LoadLibrary` ngay trong `DllMain` (`DLL_PROCESS_ATTACH`) rất dễ gây **deadlock trên khóa `LdrpLoaderLock`** (xem [[DLL Loader Lock and DllMain Constraints]]). Thiết kế chuẩn luôn giữ `DllMain` tối giản và kích hoạt logic bên trong một **hàm export** được gọi sau khi khởi tạo tiến trình hoàn tất.

### 3.2 Xử lý Import theo Ordinal bằng tệp `.def`

Khi ứng dụng chủ nhập hàm theo số ordinal không bắt đầu từ 1, chỉ dùng `__declspec(dllexport)` sẽ bị lỗi tải tiến trình.
- **Case Study — `msdtc.exe` -> `msdtctm.dll`:** Kết quả `dumpbin /IMPORTS msdtc.exe` cho thấy `msdtc.exe` nhập `DtcMainExt` từ `msdtctm.dll` duy nhất bằng **Ordinal 4**. Tệp [[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files|Module-Definition (`.def`)]] giải quyết chính xác yêu cầu này:

```def
; msdtctm.def — Ép trình liên kết MSVC gán đúng Ordinal 4 cho hàm DtcMainExt
LIBRARY msdtctm
EXPORTS
    DtcMainExt @4
```

### 3.3 So sánh Binary hệ thống Windows vs. Ứng dụng bên thứ ba có chữ ký

| Nhóm file thực thi chủ | Case Study điển hình | Đặc trưng kiến trúc & phát hiện |
| :--- | :--- | :--- |
| **Binary tích hợp sẵn của Windows** | `msdtc.exe` (`msdtctm.dll`, Ordinal `4`) | Đường dẫn chuẩn cố định ở `C:\Windows\System32`. Di chuyển `msdtc.exe` ra thư mục người dùng sẽ lập tức kích hoạt cảnh báo **bất thường đường dẫn (*path anomaly*)** trên EDR. |
| **Binary bên thứ ba (DLL đi kèm)** | Notepad++ Updater `GUP.exe` (`libcurl.dll`, `curl_easy_init`) | Chạy hợp lệ ở nhiều thư mục cài đặt khác nhau; vốn nạp `libcurl.dll` cục bộ cạnh file `.exe` nên không có bất thường đường dẫn hệ thống. |
| **Binary bên thứ ba (fallback OS DLL)** | `OpenHardwareMonitor.exe` (`DWrite.dll`, `DWriteCreateFactory`) | Tiện ích di động có chữ ký số, dò tìm `DWrite.dll` (DirectWrite của Windows) ở thư mục cục bộ trước khi lùi về `C:\Windows\System32\DWrite.dll`. |

---

## 4. Kiến trúc DLL Proxying

Hạn chế lớn của DLL Sideloading đơn giản là **làm hỏng ứng dụng chủ**: nếu DLL thay thế chỉ cài đặt 1 hàm giả mà thiếu hàng chục hàm export còn lại của `libcurl.dll` hay `DWrite.dll`, ứng dụng chủ sẽ báo lỗi thiếu export hoặc thoát đột ngột.

**DLL Proxying** giải quyết triệt để vấn đề này bằng cách đặt Proxy DLL làm lớp trung gian trong suốt trước DLL gốc đã đổi tên (ví dụ đổi tên `libcurl.dll` gốc -> `gup.dll`, hoặc sao chép/đổi tên `C:\Windows\System32\DWrite.dll` -> `Aga.Monitor.dll` trong thư mục ứng dụng):

```mermaid
flowchart TD
    Host["File thực thi chủ có chữ ký<br/>(vd: GUP.exe hoặc OpenHardwareMonitor.exe)"]
    Host -- "Nạp DLL cục bộ theo Search Order" --> Proxy["Proxy DLL<br/>(libcurl.dll / DWrite.dll)"]

    Proxy -- "Các hàm không can thiệp (Pass-Through)<br/>(Chuỗi Forwarder trong EAT qua<br/>chỉ thị linker /export)" --> Loader["Windows OS Loader<br/>Nối thẳng IAT sang DLL gốc đã đổi tên"]
    Loader --> Orig["DLL gốc đã đổi tên<br/>(gup.dll / Aga.Monitor.dll)"]

    Proxy -- "Hàm mục tiêu cần can thiệp<br/>(vd: curl_easy_init / DWriteCreateFactory)" --> Hook["Manual Forwarding Wrapper<br/>1. Tạo luồng phụ không chặn UI (CreateThread)<br/>2. LoadLibrary + GetProcAddress tới DLL gốc<br/>3. Gọi hàm gốc đúng nguyên bộ tham số"]
    Hook --> Orig
    Orig -- "Trả về giá trị chuẩn (vd: HRESULT / CURL*)" --> Host
```

### 4.1 Linker Export Forwarding (cho các hàm đi thẳng)

Toàn bộ các hàm không cần can thiệp được chuyển tiếp tự động ngay từ bảng EAT bằng chỉ thị trình liên kết `#pragma comment(linker, ...)` (xem [[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files]]):

```cpp
// Chuyển tiếp pass-through cho libcurl.dll -> DLL gốc đã đổi tên là gup.dll
#pragma comment(linker, "/export:curl_easy_cleanup=gup.curl_easy_cleanup,@3")
#pragma comment(linker, "/export:curl_easy_perform=gup.curl_easy_perform,@11")
#pragma comment(linker, "/export:curl_easy_setopt=gup.curl_easy_setopt,@14")
```

Trình nạp Windows tự động phân giải thẳng các mục này vào `gup.dll` mà không chạy một dòng lệnh nào trong Proxy DLL.

### 4.2 Manual Forwarding (cho hàm mục tiêu được can thiệp)

Với duy nhất hàm mục tiêu (chẳng hạn `DWriteCreateFactory` hoặc `curl_easy_init`), Proxy DLL xuất ra hàm C (`extern "C" __declspec(dllexport)` để tránh [[Name Mangling, extern C, and MASM Integration|C++ Name Mangling]]) khớp tuyệt đối nguyên mẫu [[Windows x64 Calling Convention and Syscall ABI|x64 ABI]], chạy tác vụ phụ trên luồng nền để không làm đơ giao diện ứng dụng, rồi gọi chuyển tiếp sang hàm gốc:

```cpp
#include <windows.h>
#include <dwrite.h>
#include <mutex>

// Khai báo con trỏ hàm khớp nguyên mẫu chuẩn DirectWrite API
using fnDWriteCreateFactory = HRESULT(WINAPI*)(
    DWRITE_FACTORY_TYPE factoryType,
    REFIID iid,
    IUnknown** factory
);

static std::once_flag g_OnceFlag;

// Tác vụ nền minh họa chạy tách biệt để không chặn luồng giao diện chính (UI thread)
DWORD WINAPI AuxiliaryRoutine(LPVOID lpParam) {
    OutputDebugStringA("[ProxyLab] DWriteCreateFactory intercepted safely outside DllMain\n");
    return 0;
}

// Hàm xuất thủ công (Manual Forwarding) giữ nguyên 100% tính năng cho ứng dụng chủ
extern "C" __declspec(dllexport) HRESULT WINAPI DWriteCreateFactory(
    DWRITE_FACTORY_TYPE factoryType,
    REFIID iid,
    IUnknown** factory
) {
    // 1. Chạy logic bổ sung đúng 1 lần trên luồng phụ (an toàn ngoài Loader Lock)
    std::call_once(g_OnceFlag, []() {
        HANDLE hThread = CreateThread(nullptr, 0, AuxiliaryRoutine, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);
    });

    // 2. Nạp DLL gốc (bản đổi tên hoặc đường dẫn tuyệt đối tới System32\DWrite.dll)
    HMODULE hOrig = LoadLibraryW(L"C:\\Windows\\System32\\DWrite.dll");
    if (!hOrig) return E_FAIL;

    auto pOriginalFn = reinterpret_cast<fnDWriteCreateFactory>(
        GetProcAddress(hOrig, "DWriteCreateFactory")
    );
    if (!pOriginalFn) return E_FAIL;

    // 3. Chuyển tiếp nguyên vẹn toàn bộ tham số và trả về mã HRESULT thực của hàm gốc
    return pOriginalFn(factoryType, iid, factory);
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL); // Giữ DllMain tối giản, tránh chạm Loader Lock
    }
    return TRUE;
}
```

Nhờ cơ chế này, ứng dụng chủ (`OpenHardwareMonitor.exe` hay `GUP.exe`) khởi chạy giao diện và hoạt động hoàn toàn bình thường như chưa từng có sự can thiệp.

---

## 5. Góc nhìn phòng thủ, Hardening và phát hiện (Detection Engineering)

Vì DLL Sideloading và DLL Proxying tận dụng hành vi thiết kế hợp lệ của trình nạp Windows chứ không khai thác lỗ hổng tràn bộ nhớ, chiến lược phòng vệ hiệu quả đòi hỏi kết hợp **lập trình an toàn**, **cưỡng chế chữ ký ở mức OS** và **tương quan telemetry nạp ảnh**:

### 5.1 Phòng ngừa và Hardening
1. **Khóa đường dẫn tìm DLL hệ thống:** Ứng dụng nên gọi **`SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`** lúc khởi chạy và chỉ định **`LOAD_LIBRARY_SEARCH_SYSTEM32`** (hoặc đường dẫn tuyệt đối) khi dùng `LoadLibraryEx`.
2. **Áp đặt chữ ký số cho cả DLL:** Triển khai **Windows Defender Application Control (WDAC)** hoặc **AppLocker DLL Rules** để xác thực chữ ký tin cậy cho mọi `.dll` được nạp, không chỉ riêng file `.exe`.
3. **Phân quyền thư mục và `CWDIllegalInDllSearch`:** Cài đặt phần mềm vào thư mục chỉ quản trị viên được ghi (`C:\Program Files\`) và bật `CWDIllegalInDllSearch` để vô hiệu hóa tìm kiếm theo CWD.

### 5.2 Kỹ thuật phát hiện (Telemetry & Forensics)
1. **Sai lệch chữ ký khi nạp ảnh (Sysmon Event ID 7 / `PsSetLoadImageNotifyRoutine`):** Cảnh báo ngay khi một **file `.exe` có chữ ký số hợp lệ** chạy từ thư mục người dùng ghi được (`Downloads`, `Temp`, `AppData`, `Users\Public`) lại nạp một **file `.dll` không có chữ ký** hoặc khác nhà phát hành nằm trong cùng thư mục đó.
2. **Bất thường đường dẫn binary hệ thống:** Phát hiện lập tức các binary gốc của Windows (`msdtc.exe`, `dism.exe`, `certutil.exe`) chạy bên ngoài `C:\Windows\System32` / `SysWOW64`.
3. **Phân tích siêu dữ liệu PE & EAT Export Forwarding:**
   - Phát hiện **mạo danh DLL hệ thống**: tệp mang tên `DWrite.dll` hay `version.dll` được nạp ngoài `System32` và không có chữ ký Microsoft.
   - Phát hiện **dấu vết Proxy DLL**: quét EAT của các DLL cục bộ mới nạp tìm chuỗi **forwarded export** trỏ sang DLL anh em tên lạ (vd: `DWrite.dll` forward sang `Aga.Monitor.*`), hoặc đối chiếu tên file trên đĩa bị lệch so với trường `OriginalFilename` trong VersionInfo của DLL gốc đã bị đổi tên.
4. **Tương quan hành vi sau khi nạp:** Theo dõi các tiện ích bên thứ ba có chữ ký số khi phát sinh hành vi lệch chuẩn hồ sơ chức năng (ví dụ công cụ đo nhiệt độ phần cứng lại mở kết nối mạng ra ngoài hoặc thay đổi quyền bộ nhớ `ntdll.dll`).

---

## 6. Bản đồ khái niệm liên quan (Satellite Notes)

- [[Windows DLL Search Order and SafeDllSearchMode]] — Kiểm tra ưu tiên `\KnownDlls`, thứ tự dò thư mục dưới `SafeDllSearchMode`, kiểm toán bằng Procmon và cơ chế phòng vệ.
- [[DLL Loader Lock and DllMain Constraints]] — Khóa `LdrpLoaderLock`, kịch bản deadlock trong `DllMain` và thiết kế chuyển logic sang hàm export.
- [[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files]] — `__declspec(dllexport)`, gán ordinal bằng file `.def` (`@4`), chỉ thị `#pragma` và so sánh hai kiểu forwarding.
- [[Portable Executable (PE) Format and Export Address Table (EAT)]] — Import Directory / IAT, import theo ordinal và chuỗi forwarder trong EAT.
- [[Windows Section Objects, File Mapping, and KnownDlls]] — Lý do các DLL thuộc `\KnownDlls` không thể bị sideload từ thư mục cục bộ.
- [[Name Mangling, extern C, and MASM Integration]] — Lý do cần `extern "C"` để tránh C++ Name Mangling làm sai lệch tên hàm export.
- [[Windows x64 Calling Convention and Syscall ABI]] — Giữ đúng quy ước gọi hàm và bố cục tham số trong Manual Forwarding.

---
title: "DLL Loader Lock (LdrpLoaderLock)"
aliases:
  - Loader Lock
  - LdrpLoaderLock
  - DllMain
  - DLL_PROCESS_ATTACH
  - DLL Initialization
tags:
  - cyber-security
  - windows-internals
  - dll-loading
  - concurrency
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[DLL Sideloading and DLL Proxying]]"
  - "[[MFC Satellite DLLs]]"
  - "[[LoadLibrary Control Flow Redirection]]"
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
  - "[[Windows DLL Search Order]]"
  - "[[DLL Export Mechanisms]]"
  - "[[Process Environment Block (PEB)]]"
---

# DLL Loader Lock (`LdrpLoaderLock`)

> [!abstract] Định nghĩa
> **Loader Lock (`LdrpLoaderLock`)** là một khóa đồng bộ toàn tiến trình (*process-wide critical section*) do trình nạp Windows (`ntdll!Ldr*`) nắm giữ xuyên suốt quá trình ánh xạ DLL và thực thi hàm điểm vào **`DllMain`**. Do khóa này tuần tự hóa mọi thao tác nạp/gỡ module và khởi tạo luồng mới, việc thực hiện lời gọi chặn (*blocking calls*), gọi `LoadLibrary`, khởi tạo COM/.NET hay chờ luồng đồng bộ ngay trong `DllMain` rất dễ gây **treo tiến trình do khóa chết (*deadlock*)**.

---

## 1. Hàm `DllMain` và 4 sự kiện vòng đời

Khi `ntdll!LdrLoadDll` ánh xạ một DLL vào bộ nhớ và giải quyết xong IAT, nó gọi `DllMain` kèm một trong 4 mã lý do (*reason codes*):

```cpp
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    switch (fdwReason) {
        case DLL_PROCESS_ATTACH:  // DLL vừa được ánh xạ vào tiến trình
            DisableThreadLibraryCalls(hinstDLL); // Giảm tranh chấp Loader Lock
            break;
        case DLL_THREAD_ATTACH:   // Một luồng mới được tạo sau khi DLL đã nạp
            break;
        case DLL_THREAD_DETACH:   // Một luồng kết thúc bình thường
            break;
        case DLL_PROCESS_DETACH:  // DLL đang bị gỡ (FreeLibrary) hoặc tiến trình sắp thoát
            break;
    }
    return TRUE; // Trả về FALSE ở DLL_PROCESS_ATTACH sẽ hủy quá trình nạp DLL!
}
```

---

## 2. Cơ chế đồng bộ của `LdrpLoaderLock` và Kịch bản Deadlock

Trình nạp Windows bảo vệ các cấu trúc quản lý module trong [[Process Environment Block (PEB)|`PEB->Ldr->InMemoryOrderModuleList`]] bằng `LdrpLoaderLock`: tại một thời điểm chỉ duy nhất một luồng được chạy trong `DllMain`.

### Deadlock kinh điển khi gọi `CreateThread` + `WaitForSingleObject` trong `DllMain`

```mermaid
sequenceDiagram
    participant T1 as Luồng 1 (Đang chạy DllMain)
    participant Lock as LdrpLoaderLock
    participant T2 as Luồng 2 (Vừa được tạo)

    T1->>Lock: Đang giữ LdrpLoaderLock trong DLL_PROCESS_ATTACH
    T1->>T2: Gọi CreateThread(...)
    T1->>T2: Gọi WaitForSingleObject(hThread2, INFINITE)
    Note over T1: Luồng 1 dừng chờ vô hạn Luồng 2 chạy xong
    T2->>Lock: Xin chiếm LdrpLoaderLock để gửi thông báo DLL_THREAD_ATTACH
    Note over T2: Luồng 2 dừng chờ vô hạn Luồng 1 nhả Lock -> DEADLOCK!
```

Ngay cả khi không gọi `WaitForSingleObject`, luồng con vừa tạo **vẫn không thể bắt đầu chạy** cho tới khi `DllMain` trả về và giải phóng `LdrpLoaderLock`.

### Các thao tác không an toàn trong `DllMain`
- Gọi `LoadLibrary` / `FreeLibrary` (dễ tạo vòng lặp phụ thuộc hoặc gọi hàm của DLL chưa khởi tạo xong).
- Gọi các hệ thống con phức tạp ngoài `ntdll.dll` và `kernel32.dll` (`user32.dll`, `advapi32.dll`, `wininet.dll`, `ole32.dll` COM, .NET CLR, RPC, `CreateProcess`).
- Dùng khóa đồng bộ đa luồng (`EnterCriticalSection`, `WaitForSingleObject`) dễ gây đảo ngược thứ tự khóa (*lock-order inversion*).

---

## 3. Hai hướng thoát khỏi Loader Lock

1. **Quy tắc chuẩn (Chuyển logic sang hàm Export):** Giữ `DllMain` tối giản (`DisableThreadLibraryCalls`) và kích hoạt tác vụ chính trong một hàm export được ứng dụng chủ gọi sau khi khởi động (như `DtcMainExt`, `curl_easy_init`, `DWriteCreateFactory` trong [[DLL Sideloading and DLL Proxying]]):

```cpp
#include <windows.h>
#include <mutex>

static std::once_flag g_InitFlag;

DWORD WINAPI BackgroundWorker(LPVOID lpParam) {
    // Thực thi tác vụ nặng / I/O an toàn ngoài Loader Lock
    return 0;
}

extern "C" __declspec(dllexport) void WINAPI ExportedEntryPoint() {
    std::call_once(g_InitFlag, []() {
        HANDLE hThread = CreateThread(nullptr, 0, BackgroundWorker, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);
    });
}
```

2. **Trường hợp đặc thù không có hàm Export được gọi ([[MFC Satellite DLLs]]):** Khi ứng dụng chủ chỉ gọi `LoadLibraryA` (như `hpbprndi.exe` nạp `hpbprndiLOC.dll`), mã độc buộc phải dùng kỹ thuật như [[LoadLibrary Control Flow Redirection]] để vá tạm địa chỉ trả về trong `LoadLibraryExA`, thoát `DllMain` cho Windows nhả `LdrpLoaderLock`, rồi chiếm lại luồng ngay sau đó.

---

## Liên kết liên quan
- [[DLL Sideloading and DLL Proxying]]
- [[MFC Satellite DLLs]]
- [[LoadLibrary Control Flow Redirection]]
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]
- [[Windows DLL Search Order]]
- [[DLL Export Mechanisms]]
- [[Process Environment Block (PEB)]]

---
title: "DLL Loader Lock and DllMain Constraints"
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
  - "[[Windows DLL Search Order and SafeDllSearchMode]]"
  - "[[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files]]"
  - "[[Process Environment Block (PEB) and Thread Environment Block (TEB)]]"
---

# DLL Loader Lock và các ràng buộc bên trong `DllMain`

> [!abstract] Định nghĩa
> Mọi Dynamic Link Library (DLL) trên Windows đều có thể khai báo hàm điểm vào tùy chọn mang tên **`DllMain`**, được hệ điều hành tự động gọi mỗi khi DLL được gắn vào hoặc tháo khỏi một tiến trình/luồng. Vì trình nạp Windows luôn giữ một khóa đồng bộ toàn tiến trình gọi là **Loader Lock (`LdrpLoaderLock`)** xuyên suốt quá trình chạy `DllMain`, việc thực hiện các lời gọi chặn (*blocking calls*), chờ đồng bộ luồng hoặc gọi `LoadLibrary` bên trong `DllMain` rất dễ gây **treo tiến trình do khóa chết (*deadlock*)** hoặc lỗi khởi tạo — một ràng buộc thiết kế cực kỳ quan trọng trong cả phát triển phần mềm lẫn [[DLL Sideloading and DLL Proxying]].

---

## 1. Cấu trúc hàm `DllMain` và 4 sự kiện vòng đời

Khi `ntdll!LdrLoadDll` ánh xạ một DLL vào bộ nhớ và giải quyết xong IAT, nó gọi `DllMain` kèm một trong 4 mã lý do (*reason codes*):

```cpp
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    switch (fdwReason) {
        case DLL_PROCESS_ATTACH:  // DLL vừa được ánh xạ vào tiến trình
            // Tắt thông báo tạo/hủy luồng nếu không cần để giảm tranh chấp Loader Lock
            DisableThreadLibraryCalls(hinstDLL);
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

## 2. Cơ chế hoạt động của Loader Lock (`LdrpLoaderLock`)

Bên trong `ntdll.dll`, trình nạp Windows bảo vệ toàn bộ các cấu trúc quản lý module (như danh sách `PEB->Ldr->InMemoryOrderModuleList`; xem [[Process Environment Block (PEB) and Thread Environment Block (TEB)]]) bằng một *critical section* duy nhất dùng chung cho cả tiến trình gọi là **Loader Lock (`LdrpLoaderLock`)**.

Mỗi khi bất kỳ luồng nào nạp DLL, gỡ DLL, khởi tạo luồng mới hay kết thúc luồng, luồng đó buộc phải chiếm quyền sở hữu `LdrpLoaderLock`:
1. Đảm bảo hai luồng không bao giờ đồng thời sửa đổi danh sách module gây hỏng con trỏ.
2. Toàn bộ các lệnh gọi `DllMain` trong tiến trình đều bị **tuần tự hóa nghiêm ngặt** — tại một thời điểm chỉ duy nhất một luồng được chạy bên trong `DllMain`.

---

## 3. Kịch bản Deadlock kinh điển và các thao tác bị cấm trong `DllMain`

### 3.1 Deadlock khi tạo luồng mới rồi chờ ngay trong `DllMain`

Một lỗi rất thường gặp là gọi `CreateThread` bên trong `DllMain` rồi lập tức gọi `WaitForSingleObject` đợi luồng con đó hoàn tất:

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

Ngay cả khi không gọi `WaitForSingleObject`, luồng con vừa tạo **vẫn không thể bắt đầu chạy hàm luồng của nó** cho đến khi `DllMain` trả về và giải phóng `LdrpLoaderLock`.

### 3.2 Các thao tác không an toàn khác trong `DllMain`
- **Gọi `LoadLibrary` / `FreeLibrary`:** Có thể tạo vòng lặp phụ thuộc giữa các DLL hoặc gọi nhầm vào hàm của một DLL chưa hoàn tất `DLL_PROCESS_ATTACH`.
- **Gọi các hệ thống con phức tạp:** Gọi API thuộc `user32.dll` (vd: `MessageBox`), `advapi32.dll`, `wininet.dll`, `ole32.dll` (COM), RPC hoặc `CreateProcess` ngay trong `DllMain` tiềm ẩn rủi ro cao vì ở thời điểm đó chỉ chắc chắn `ntdll.dll` và `kernel32.dll` đã khởi tạo xong.
- **Dùng cơ chế đồng bộ đa luồng (`EnterCriticalSection`, `WaitForSingleObject`):** Dễ gây đảo ngược thứ tự khóa (*lock-order inversion*) với luồng khác đang đợi `LdrpLoaderLock`.

---

## 4. Quy tắc thiết kế chuẩn: Chuyển logic sang hàm Export

Khuyến nghị chính thức của Microsoft chỉ rõ: `DllMain` chỉ nên thực hiện các tác vụ cực kỳ gọn nhẹ (như `DisableThreadLibraryCalls` hoặc cấp phát TLS), còn toàn bộ logic phức tạp phải đặt vào một **hàm được xuất ra (*exported function*)** mà chương trình chủ gọi *sau khi* tiến trình đã nạp xong toàn bộ DLL và đã nhả `LdrpLoaderLock`.

```cpp
// Mẫu thiết kế an toàn: giữ DllMain tối giản, đẩy xử lý sang hàm export dùng std::call_once
#include <windows.h>
#include <mutex>

static std::once_flag g_InitFlag;

DWORD WINAPI BackgroundWorker(LPVOID lpParam) {
    // Thực thi tác vụ nặng / I/O / giao diện an toàn ngoài Loader Lock
    return 0;
}

extern "C" __declspec(dllexport) void WINAPI ExportedEntryPoint() {
    // Chỉ khởi chạy tác vụ nền đúng 1 lần, không chặn luồng chính của ứng dụng chủ
    std::call_once(g_InitFlag, []() {
        HANDLE hThread = CreateThread(nullptr, 0, BackgroundWorker, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);
    });
}
```

Đây chính là lý do trong [[DLL Sideloading and DLL Proxying]], mã tùy biến không đặt trong `DllMain` mà luôn được gắn vào một hàm export thực sự được chương trình chủ gọi sau khi khởi động (như `DtcMainExt`, `curl_easy_init` hoặc `DWriteCreateFactory`).

---

## Liên kết liên quan
- [[DLL Sideloading and DLL Proxying]]
- [[Windows DLL Search Order and SafeDllSearchMode]]
- [[DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files]]
- [[Process Environment Block (PEB) and Thread Environment Block (TEB)]]

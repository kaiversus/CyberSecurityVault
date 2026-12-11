---
title: "LoadLibrary Control Flow Redirection"
aliases:
  - Control Flow Redirection
  - Return Address Hijacking
  - Self-Restoring Transient Patch
tags:
  - cyber-security
  - windows-internals
  - dll-loading
  - evasion
  - concept-note
type: concept
created: 2026-12-10
related:
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
  - "[[DLL Loader Lock (LdrpLoaderLock)]]"
  - "[[MFC Satellite DLLs]]"
  - "[[Anti-Tampering]]"
  - "[[Virtual Memory Protections]]"
---

# LoadLibrary Control Flow Redirection

> [!abstract] Định nghĩa
> **LoadLibrary Control Flow Redirection** là một kỹ thuật chuyển hướng luồng điều khiển tinh vi (được quan sát trong bộ 3 hàm `Qtupnngh` + `Iotnj` + `Waoqmz` của [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]), cho phép một DLL bị nạp qua `LoadLibraryA` **thoát an toàn khỏi khóa [[DLL Loader Lock (LdrpLoaderLock)|`LdrpLoaderLock`]] của `DllMain`** mà không cần tạo luồng mới (`CreateThread`) hay chờ hàm export khác được gọi. Kỹ thuật thực hiện điều này bằng cách vá tạm địa chỉ trả về của `LoadLibraryExW` bên trong `LoadLibraryExA`, chiếm lại quyền điều khiển ngay khi quá trình nạp DLL vừa kết thúc, rồi **lập tức ghi trả các byte gốc** để xóa dấu vết can thiệp.

---

## 1. Bài toán kỹ thuật cần giải quyết

Khi một DLL bị sideload thông qua [[MFC Satellite DLLs|MFC Satellite DLL (`*LOC.dll`)]], ứng dụng chủ chỉ gọi `LoadLibraryA` để tìm tài nguyên mà **không bao giờ gọi bất kỳ hàm export nào** của DLL đó. Toàn bộ mã độc buộc phải khởi phát từ `DllMain`. Tuy nhiên, mọi mã chạy trong `DllMain` bị kẹt dưới [[DLL Loader Lock (LdrpLoaderLock)|`LdrpLoaderLock`]]: khởi tạo COM, nạp .NET CLR hay chờ luồng đồng bộ sẽ gây **deadlock** treo tiến trình.

LoadLibrary Control Flow Redirection giải quyết đồng thời 3 bài toán:
1. Thoát hoàn toàn khỏi `DllMain` để Windows nhả `LdrpLoaderLock`.
2. Không tạo luồng mới (`CreateThread` — tránh kernel callback `PsSetCreateThreadNotifyRoutine`).
3. Không để lại bản vá vĩnh viễn trên `kernelbase.dll` (né tránh bộ quét toàn vẹn bộ nhớ).

---

## 2. Cơ chế hoạt động 7 bước

```mermaid
sequenceDiagram
    participant Host as hpbprndi.exe
    participant K32 as LoadLibraryA -> LoadLibraryExA -> LoadLibraryExW
    participant DLL as hpbprndiLOC.dll (Trong Loader Lock)
    participant Payload as Qtupnngh (Lần chạy 2 - Ngoài Loader Lock)

    Host->>K32: LoadLibraryA("hpbprndiLOC.dll")
    K32->>DLL: Gọi DllMain(DLL_PROCESS_ATTACH)
    Note over DLL: 1-2. Tìm địa chỉ đích giữa thân hàm Qtupnngh<br/>3. Stack Walk tìm Return Address trong LoadLibraryExA<br/>4. Sao lưu các byte gốc tại Return Address<br/>5. Vá tạm (Transient Patch) lệnh CALL/JMP tới đích
    DLL-->>K32: DllMain trả về TRUE (Trình nạp nhả LdrpLoaderLock!)
    K32-->>K32: LoadLibraryExW kết thúc -> RET về LoadLibraryExA
    K32->>Payload: CPU chạy lệnh vừa vá -> Nhảy vào giữa Qtupnngh!
    Note over Payload: 6. Ghi trả nguyên vẹn byte gốc về LoadLibraryExA (Self-Unhook)<br/>7. Chạy an toàn ngoài Loader Lock (HWBP -> COM -> .NET)
```

1. **Locate Proximal Address:** Lấy một địa chỉ tham chiếu gần đích bên trong hàm mục tiêu (`Qtupnngh`).
2. **Resolve Final Target:** Dò từ địa chỉ tham chiếu để xác định chính xác địa chỉ lệnh ở giữa thân hàm `Qtupnngh` cho lần chạy thứ 2.
3. **Stack Walk for Return Address:** Duyệt ngược ngăn xếp (*stack walk*) tìm địa chỉ trả về của lời gọi `LoadLibraryExW` nằm bên trong hàm `LoadLibraryExA` (thuộc chuỗi `LoadLibraryA -> LoadLibraryExA -> LoadLibraryExW`).
4. **State Preservation:** Sao lưu các byte mã máy gốc tại địa chỉ trả về đó.
5. **Control Flow Hijack (Transient Patch):** Tạm đổi quyền trang nhớ và vá các byte tại địa chỉ trả về bằng lệnh gọi/nhảy về đích trong `Qtupnngh`, sau đó kết thúc `DllMain` bình thường để hệ điều hành giải phóng `LdrpLoaderLock`.
6. **Restoration (Self-Unhooking):** Ngay khi `LoadLibraryExW` trả về và luồng nhảy vào lần chạy thứ 2 của `Qtupnngh`, đoạn mã lập tức **ghi trả byte gốc vào `LoadLibraryExA`** để xóa bằng chứng hook.
7. **Payload Execution:** Logic chính (HWBP bypass, COM/WMI/Shell, nạp .NET) chạy tự do bên ngoài Loader Lock dưới ngữ cảnh gọi tưởng chừng hợp lệ của `LoadLibraryA`.

---

## 3. Góc nhìn phòng thủ và Phát hiện (Detection Engineering)

- **Sự kiện ETW-TI `PROTECTVM` trên `kernelbase.dll`:** Dù bản vá chỉ tồn tại trong vài micro-giây rồi tự hoàn nguyên, hành động ghi lên `.text` của `LoadLibraryExA` vẫn bắt buộc gọi `NtProtectVirtualMemory` — kích hoạt sự kiện ETW-TI và vĩnh viễn tách trang nhớ **Copy-on-Write** (`Shared = 0` trong Working Set; xem [[Virtual Memory Protections]]).
- **Import `dbghelp.dll` bất thường:** Nhiều biến thể dùng `dbghelp.dll` (`SymInitialize`, `StackWalk64`, `SymCleanup`) để duyệt ngăn xếp chính xác — đây cũng là một điều kiện nhận diện trong quy tắc YARA `turla_kazuar_v3_native_loader`.

---

## Liên kết liên quan
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]
- [[DLL Loader Lock (LdrpLoaderLock)]]
- [[MFC Satellite DLLs]]
- [[Anti-Tampering]]
- [[Virtual Memory Protections]]

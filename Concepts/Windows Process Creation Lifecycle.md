---
title: "Windows Process Creation Lifecycle"
aliases:
  - CREATE_SUSPENDED
  - DEBUG_PROCESS
  - DebugActiveProcessStop
  - Process Initialization Lifecycle
  - NtCreateUserProcess
  - LdrInitializeThunk
tags:
  - cyber-security
  - windows-internals
  - process-management
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Per-Boot Shared ASLR]]"
  - "[[NTDLL Unhooking]]"
  - "[[Inline Hooking - User-Mode API Hooking]]"
  - "[[KnownDlls]]"
  - "[[Portable Executable (PE) Format]]"
---

# Vòng đời khởi tạo tiến trình Windows (`CREATE_SUSPENDED` / `DEBUG_PROCESS`)

> [!abstract] Định nghĩa
> Quá trình khởi tạo một tiến trình user-mode trên Windows chia làm hai giai đoạn rõ rệt: **giai đoạn nhân (`NtCreateUserProcess`)** chỉ ánh xạ file `.exe` và bản `ntdll.dll` nguyên bản từ [[KnownDlls|`\KnownDlls`]], còn **giai đoạn trình nạp người dùng (`ntdll!LdrInitializeThunk`)** mới nạp các DLL còn lại và chạy các APC tiêm DLL giám sát của EDR. Việc dùng cờ **`CREATE_SUSPENDED`** hoặc **`DEBUG_PROCESS`** dừng tiến trình con ngay giữa hai giai đoạn này — giữ ảnh `ntdll.dll` trong tiến trình con ở trạng thái hoàn toàn sạch trước khi user-mode hook kịp gắn vào.

---

## 1. Vòng đời khởi tạo tiến trình 2 giai đoạn

```mermaid
flowchart TD
    A["Tiến trình cha gọi CreateProcessA/W(...)"] --> B["Giai đoạn nhân (NtCreateUserProcess)<br/>1. Tạo EPROCESS & không gian địa chỉ ảo<br/>2. Ánh xạ ảnh .exe chính<br/>3. Ánh xạ ntdll.dll nguyên bản từ \KnownDlls<br/>4. Tạo luồng đầu tiên -> ntdll!LdrInitializeThunk"]
    B -- "CREATE_SUSPENDED / DEBUG_PROCESS<br/>dừng thực thi TẠI ĐÂY" --> Pause["Trạng thái tạm dừng sớm<br/>CHỈ có .exe + ntdll.dll nguyên bản"]
    B -- "Tiếp tục thực thi bình thường" --> C["Giai đoạn User-Mode Loader (LdrInitializeThunk)<br/>1. Phân giải IAT & nạp kernel32.dll, kernelbase.dll...<br/>2. Kernel APC / EDR Driver nạp DLL giám sát<br/>3. EDR gắn inline hook vào .text của ntdll.dll"]
    C --> D["Chuyển quyền sang điểm vào ứng dụng (main / WinMain)"]
```

---

## 2. So sánh cờ `CREATE_SUSPENDED` và `DEBUG_PROCESS`

| Cờ khởi tạo | Giá trị Hex | Hành vi hệ điều hành | Quy trình thu dọn tài nguyên (Teardown) |
| :--- | :--- | :--- | :--- |
| **`CREATE_SUSPENDED`** | `0x00000004` | Tạo tiến trình và luồng chính ở trạng thái tạm dừng (`SuspendCount = 1`). Chưa có lệnh user-mode nào chạy tới khi gọi `ResumeThread`. | `TerminateProcess(pi.hProcess, 0)` (hoặc `ResumeThread`), rồi `CloseHandle`. |
| **`DEBUG_PROCESS`** | `0x00000001` | Gắn tiến trình cha làm debugger của tiến trình con; tiến trình con tự dừng ở điểm ngắt khởi tạo ban đầu. | **Bắt buộc gọi `DebugActiveProcessStop(pi.dwProcessId)`** để gỡ debug object trước khi `TerminateProcess` và `CloseHandle`. |

### Ví dụ mã C++ khởi tạo `DEBUG_PROCESS`, đọc bộ nhớ qua Shared ASLR và dọn dẹp chuẩn
```cpp
bool InspectEarlyProcessModule(LPCWSTR wszTargetExe, PVOID pSharedBase, SIZE_T sImageSize, std::vector<BYTE>& outImage) {
    STARTUPINFOW        si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};

    if (!CreateProcessW(wszTargetExe, nullptr, nullptr, nullptr, FALSE, DEBUG_PROCESS, nullptr, nullptr, &si, &pi)) {
        return false;
    }

    outImage.resize(sImageSize);
    SIZE_T sBytesRead = 0;

    // Nhờ Per-Boot Shared ASLR, pSharedBase và sImageSize trùng khớp giữa cha và con
    bool ok = ReadProcessMemory(pi.hProcess, pSharedBase, outImage.data(), sImageSize, &sBytesRead) != FALSE;

    // Bắt buộc tách debugger trước khi chấm dứt tiến trình con
    DebugActiveProcessStop(pi.dwProcessId);
    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ok && (sBytesRead == sImageSize);
}
```

---

## 3. Góc nhìn phòng thủ và Telemetry

- **Sysmon Event ID 1 / `PsSetCreateProcessNotifyRoutine`:** Tiến trình bất thường tạo tiến trình con hợp lệ (`calc.exe`, `notepad.exe`) với cờ `CREATE_SUSPENDED` hoặc `DEBUG_PROCESS` rồi hủy ngay sau vài mili-giây là chỉ dấu hành vi mạnh (gặp ở cả [[NTDLL Unhooking]] lẫn Process Hollowing).
- **Sysmon Event ID 10 / `ObRegisterCallbacks`:** Mở handle `PROCESS_VM_READ` và gọi `ReadProcessMemory` đọc đúng vùng địa chỉ `ntdll.dll` của tiến trình con vừa tạo.

---

## Liên kết liên quan
- [[Per-Boot Shared ASLR]]
- [[NTDLL Unhooking]]
- [[Inline Hooking - User-Mode API Hooking]]
- [[KnownDlls]]
- [[Portable Executable (PE) Format]]

---
title: "Windows Process Creation, Suspended Processes, and Shared ASLR"
aliases:
  - CREATE_SUSPENDED
  - DEBUG_PROCESS
  - DebugActiveProcessStop
  - Shared ASLR
  - Per-Boot ASLR
  - Process Initialization Lifecycle
tags:
  - cyber-security
  - windows-internals
  - process-management
  - memory-layout
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[NTDLL Unhooking]]"
  - "[[User-Mode API Hooking and Inline Hooking]]"
  - "[[Portable Executable (PE) Format and Export Address Table (EAT)]]"
  - "[[Process Environment Block (PEB) and Thread Environment Block (TEB)]]"
  - "[[Windows Section Objects, File Mapping, and KnownDlls]]"
---

# Quy trình tạo tiến trình Windows, Suspended Process và Shared ASLR

> [!abstract] Định nghĩa
> Khi Windows khởi tạo một tiến trình user-mode mới, quá trình nạp ảnh thực thi được chia làm hai giai đoạn tách biệt: **giai đoạn nhân (*kernel phase*)** chỉ ánh xạ file thực thi chính (`.exe`) và `ntdll.dll`, còn **giai đoạn trình nạp người dùng (*user-mode loader phase*)** mới nạp các DLL phụ thuộc còn lại và cho phép cảm biến bảo mật gắn DLL giám sát user-mode. Kết hợp cờ tạo tiến trình **`CREATE_SUSPENDED`** hoặc **`DEBUG_PROCESS`** với cơ chế **Per-Boot Shared ASLR** của Windows (ánh xạ `ntdll.dll` ở cùng một địa chỉ ảo trên mọi tiến trình trong một phiên khởi động máy) giải thích vì sao tiến trình con ở trạng thái tạm dừng sớm luôn mang bản `ntdll.dll` nguyên bản tại đúng địa chỉ nền đã biết.

---

## 1. Vòng đời khởi tạo tiến trình 2 giai đoạn trên Windows

Để hiểu chính xác thời điểm [[User-Mode API Hooking and Inline Hooking|EDR user-mode inline hook]] được cài vào bộ nhớ, cần theo dõi trình tự khởi động tiến trình từ `CreateProcess` tới `main()`:

```mermaid
flowchart TD
    A["Tiến trình cha gọi CreateProcessA/W(...)"] --> B["Giai đoạn nhân (NtCreateUserProcess)<br/>1. Tạo EPROCESS & không gian địa chỉ ảo<br/>2. Ánh xạ ảnh .exe chính<br/>3. Ánh xạ ntdll.dll nguyên bản từ \KnownDlls<br/>4. Tạo luồng đầu tiên -> ntdll!LdrInitializeThunk"]
    B -- "CREATE_SUSPENDED / DEBUG_PROCESS<br/>dừng thực thi TẠI ĐÂY" --> Pause["Trạng thái tạm dừng sớm<br/>CHỈ có .exe + ntdll.dll nguyên bản"]
    B -- "Tiếp tục thực thi bình thường" --> C["Giai đoạn User-Mode Loader (LdrInitializeThunk)<br/>1. Phân giải IAT & nạp kernel32.dll, kernelbase.dll...<br/>2. Kernel APC / EDR Driver nạp DLL giám sát<br/>3. EDR gắn inline hook vào .text của ntdll.dll"]
    C --> D["Chuyển quyền sang điểm vào ứng dụng (main / WinMain)"]
```

1. **Giai đoạn nhân (`NtCreateUserProcess`):** Nhân Windows cấp phát `EPROCESS` và `PEB`, ánh xạ ảnh `.exe`, ánh xạ bản `ntdll.dll` sạch từ `\KnownDlls`, và đặt luồng chính sẵn sàng chạy tại `ntdll!LdrInitializeThunk`.
2. **Giai đoạn User-Mode Loader (`LdrInitializeThunk`):** Chỉ khi luồng chính thực sự bắt đầu chạy ở Ring 3, trình nạp trong `ntdll.dll` mới khởi tạo heap, nạp đệ quy các DLL nhập vào, chạy các hàm `DllMain`, và xử lý các hàng đợi *Asynchronous Procedure Call (APC)* — kênh chính để driver EDR nạp DLL theo dõi user-mode vào tiến trình mới.

Vì bước gắn inline hook diễn ra ở giai đoạn user-mode, việc dừng tiến trình con ngay sau giai đoạn nhân khiến ảnh `ntdll.dll` bên trong nó ở trạng thái hoàn toàn nguyên bản.

---

## 2. So sánh cờ `CREATE_SUSPENDED` và `DEBUG_PROCESS`

Win32 API `CreateProcessA` / `CreateProcessW` cung cấp hai cờ cho phép kiểm soát trạng thái khởi tạo sớm của tiến trình con:

| Cờ khởi tạo | Giá trị Hex | Hành vi hệ điều hành | Quy trình thu dọn tài nguyên (Teardown) |
| :--- | :--- | :--- | :--- |
| **`CREATE_SUSPENDED`** | `0x00000004` | Tạo tiến trình và luồng chính ở trạng thái tạm dừng (`SuspendCount = 1`). Chưa có lệnh user-mode nào chạy cho tới khi gọi `ResumeThread`. | Kết thúc bằng `TerminateProcess(pi.hProcess, 0)` (hoặc cho chạy tiếp bằng `ResumeThread`), rồi `CloseHandle`. |
| **`DEBUG_PROCESS`** | `0x00000001` | Gắn tiến trình cha làm trình gỡ lỗi (*debugger*) của tiến trình con. Tiến trình con tự dừng ở điểm ngắt khởi tạo ban đầu trước khi chạy mã ứng dụng. | **Bắt buộc gọi `DebugActiveProcessStop(pi.dwProcessId)`** để gỡ phiên gỡ lỗi trước khi gọi `TerminateProcess` và `CloseHandle`. |

> [!warning] Lưu ý quan trọng khi đóng tiến trình tạo bằng `DEBUG_PROCESS`
> Khi tiến trình con được tạo kèm `DEBUG_PROCESS`, tiến trình cha đang giữ một *debug object* gắn với tiến trình con. Việc gọi **`DebugActiveProcessStop(pi.dwProcessId)`** để tách trình gỡ lỗi trước khi gọi `TerminateProcess` đảm bảo tiến trình con được dọn dẹp sạch sẽ, tránh để lại trạng thái debug treo trong hệ điều hành.

---

## 3. Cơ chế Per-Boot Shared System DLL ASLR trên Windows

Thoạt nhìn, muốn đọc một module hệ thống từ tiến trình con bằng `ReadProcessMemory`, ta tưởng cần phải truy vấn từ xa [[Process Environment Block (PEB) and Thread Environment Block (TEB)|PEB]] của tiến trình con để tìm địa chỉ ASLR. Tuy nhiên trên Windows, bước này không cần thiết nhờ **Per-Boot Shared System DLL ASLR**:

- **Tối ưu RAM vật lý:** Các DLL hệ thống (`ntdll.dll`, `kernel32.dll`, `kernelbase.dll`...) có mặt trong mọi tiến trình. Để toàn bộ tiến trình có thể dùng chung cùng một khung RAM vật lý (qua Copy-on-Write) mà không phải tính lại *base relocation* riêng lẻ, Windows chỉ ngẫu nhiên hóa địa chỉ nền của các DLL hệ thống **một lần duy nhất mỗi khi khởi động máy (*per-boot*)**.
- **Tính bất biến địa chỉ giữa các tiến trình:** Trong suốt một phiên bật máy, `ntdll.dll` luôn nằm tại **cùng một địa chỉ ảo (`pLocalNtdllBase`)** và có **cùng `OptionalHeader.SizeOfImage`** ở cả tiến trình cha lẫn tiến trình con cùng kiến trúc (x64 -> x64).

```mermaid
flowchart LR
    subgraph Parent ["Tiến trình cha (ntdll.dll hiện tại)"]
        P1["Base: 0x00007FFA24100000<br/>SizeOfImage: 0x1F8000<br/>Trạng thái: Đã khởi tạo đầy đủ (có thể có hook)"]
    end

    subgraph Child ["Tiến trình con tạm dừng (ntdll.dll nguyên bản)"]
        C1["Base: 0x00007FFA24100000 (GIỐNG HỆT)<br/>SizeOfImage: 0x1F8000 (GIỐNG HỆT)<br/>Trạng thái: Ảnh sạch vừa map từ kernel"]
    end

    C1 -- "ReadProcessMemory(hChild, pLocalBase, ...)" --> P1
```

### Ví dụ mã C++ minh họa khởi tạo `DEBUG_PROCESS` và vòng đời dọn dẹp chuẩn

```cpp
// Minh họa vòng đời tạo tiến trình ở chế độ DEBUG_PROCESS, kiểm tra bộ nhớ qua Shared ASLR và dọn dẹp sạch
bool InspectEarlyProcessModule(LPCWSTR wszTargetExe, PVOID pSharedBase, SIZE_T sImageSize, std::vector<BYTE>& outImage) {
    STARTUPINFOW        si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};

    // Khởi chạy ở trạng thái DEBUG_PROCESS (dừng trước khi user-mode loader chạy xong)
    if (!CreateProcessW(wszTargetExe, nullptr, nullptr, nullptr, FALSE, DEBUG_PROCESS, nullptr, nullptr, &si, &pi)) {
        return false;
    }

    outImage.resize(sImageSize);
    SIZE_T sBytesRead = 0;

    // Nhờ Per-Boot Shared ASLR, pSharedBase và sImageSize trùng khớp giữa tiến trình cha và con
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

## 4. Góc nhìn phòng thủ và Telemetry

Việc tạo tiến trình con ở trạng thái tạm dừng hoặc gỡ lỗi chỉ để đọc bộ nhớ rồi lập tức hủy tiến trình để lại dấu vết hành vi rất dễ nhận diện với EDR hiện đại:
1. **Telemetry khởi tạo tiến trình (`PsSetCreateProcessNotifyRoutine` / Sysmon Event ID 1):** Một tiến trình bất thường tạo ra tiến trình con hợp lệ (như `calc.exe`, `notepad.exe`) với cờ `CREATE_SUSPENDED` hoặc `DEBUG_PROCESS` rồi chấm dứt trong vài mili-giây là chỉ dấu hành vi độ tin cậy cao (cũng thường gặp trong Process Hollowing).
2. **Truy cập bộ nhớ xuyên tiến trình (Sysmon Event ID 10 / `ObRegisterCallbacks`):** Mở handle với quyền `PROCESS_VM_READ` và gọi `NtReadVirtualMemory` nhắm đúng dải địa chỉ ảo của `ntdll.dll` tương quan rất chặt với [[NTDLL Unhooking]] từ tiến trình tạm dừng.
3. **Giám sát ở tầng nhân:** Các cảm biến tiên tiến theo dõi trực tiếp `NtCreateUserProcess` và `NtMapViewOfSection` ngay tại Ring 0 để phát hiện bất thường ở giai đoạn tạo tiến trình sớm.

---

## Liên kết liên quan
- [[NTDLL Unhooking]]
- [[User-Mode API Hooking and Inline Hooking]]
- [[Portable Executable (PE) Format and Export Address Table (EAT)]]
- [[Process Environment Block (PEB) and Thread Environment Block (TEB)]]
- [[Windows Section Objects, File Mapping, and KnownDlls]]

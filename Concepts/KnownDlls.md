---
title: "KnownDlls"
aliases:
  - \KnownDlls
  - KnownDLLs Directory
  - Windows Object Manager
  - WinObj
tags:
  - cyber-security
  - windows-internals
  - kernel-objects
  - dll-loading
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Windows Section Objects - File Mapping]]"
  - "[[Windows DLL Search Order]]"
  - "[[Windows Native API]]"
  - "[[NTDLL Unhooking]]"
  - "[[DLL Sideloading and DLL Proxying]]"
---

# Thư mục nhân `\KnownDlls`

> [!abstract] Định nghĩa
> **`\KnownDlls`** (và `\KnownDlls32` cho WoW64 32-bit) là thư mục đặc biệt trong không gian tên **Windows Object Manager** (xem được bằng Sysinternals **WinObj**), chứa các [[Windows Section Objects - File Mapping|Section Object]] đã ánh xạ sẵn từ lúc khởi động máy cho các DLL hệ thống trọng yếu (`ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, `user32.dll`, `advapi32.dll`...). `\KnownDlls` vừa tăng tốc nạp tiến trình, vừa ngăn chặn [[DLL Sideloading and DLL Proxying|DLL Sideloading]] trên các DLL lõi, vừa thường bị khai thác làm nguồn ảnh sạch không đọc đĩa cho [[NTDLL Unhooking]].

---

## 1. Cơ chế khởi tạo bởi `smss.exe` và hai mục đích kiến trúc

Trong giai đoạn boot sớm, **Session Manager Subsystem (`smss.exe`)** đọc khóa Registry:
```text
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs
```
Với mỗi DLL trong danh sách, `smss.exe` mở tệp chuẩn từ `C:\Windows\System32`, tạo một Section Object cố định và đăng ký vào `\KnownDlls`:
1. **Tối ưu hiệu năng:** Mọi tiến trình mới ánh xạ trực tiếp từ Section Object dựng sẵn trong RAM thay vì mở và phân tích đĩa lặp đi lặp lại.
2. **Bảo vệ Search Order:** Vì `\KnownDlls` được kiểm tra **trước** thư mục chứa `.exe` trong [[Windows DLL Search Order]], đặt file giả `kernel32.dll` hay `ntdll.dll` cạnh ứng dụng hoàn toàn vô tác dụng.

---

## 2. Truy cập `\KnownDlls` bằng Native API `NtOpenSection`

Hàm Win32 `OpenFileMapping` báo lỗi **`ERROR_BAD_PATHNAME` (`161`)** với `L"\\KnownDlls\\ntdll.dll"` vì lớp bọc Win32 tự chèn tiền tố `\BaseNamedObjects\`. Để mở trực tiếp đường dẫn gốc của Object Manager, phải dùng [[Windows Native API|Native API]] **`NtOpenSection`**:

```cpp
using fnNtOpenSection = NTSTATUS(NTAPI*)(
    PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes
);

PVOID MapKnownDllReadOnly(LPCWSTR wszKnownDllPath) {
    auto pNtOpenSection = reinterpret_cast<fnNtOpenSection>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtOpenSection")
    );

    UNICODE_STRING uSectionName = {};
    uSectionName.Buffer        = const_cast<PWSTR>(wszKnownDllPath);
    uSectionName.Length        = static_cast<USHORT>(wcslen(wszKnownDllPath) * sizeof(WCHAR));
    uSectionName.MaximumLength = uSectionName.Length + sizeof(WCHAR);

    OBJECT_ATTRIBUTES objAttr = {};
    InitializeObjectAttributes(&objAttr, &uSectionName, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE hSection = nullptr;
    NTSTATUS status = pNtOpenSection(&hSection, SECTION_MAP_READ, &objAttr);
    if (!NT_SUCCESS(status) || !hSection) return nullptr;

    PVOID pView = MapViewOfFile(hSection, FILE_MAP_READ, 0, 0, 0);
    CloseHandle(hSection);
    return pView; // Ảnh đã căn sẵn VirtualAddress 0x1000, không phát sinh CreateFile trên đĩa
}
```

---

## 3. Góc nhìn phòng thủ và Telemetry

Hành vi mở trực tiếp `\KnownDlls\ntdll.dll` từ mã ứng dụng (bên ngoài quy trình nạp chuẩn `LdrLoadDll`) là tín hiệu bất thường rõ rệt có thể phát hiện qua kiểm toán handle nhân và ETW, đặc biệt khi kết hợp với thao tác `VirtualProtect` trên `ntdll.dll`.

---

## Liên kết liên quan
- [[Windows Section Objects - File Mapping]]
- [[Windows DLL Search Order]]
- [[Windows Native API]]
- [[NTDLL Unhooking]]
- [[DLL Sideloading and DLL Proxying]]

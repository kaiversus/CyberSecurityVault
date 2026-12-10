---
title: "Windows Section Objects, File Mapping, and KnownDlls"
aliases:
  - Section Objects
  - KnownDlls
  - SEC_IMAGE_NO_EXECUTE
  - SEC_IMAGE
  - File Mapping
  - WinObj
  - PsSetLoadImageNotifyRoutine
tags:
  - cyber-security
  - windows-internals
  - kernel-objects
  - memory-management
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[NTDLL Unhooking]]"
  - "[[Windows Native API and Virtual Memory Protections]]"
  - "[[Portable Executable (PE) Format and Export Address Table (EAT)]]"
  - "[[Windows DLL Search Order and SafeDllSearchMode]]"
---

# Windows Section Objects, File Mapping và thư mục `\KnownDlls`

> [!abstract] Định nghĩa
> **Section Object** là một đối tượng lõi của nhân Windows đại diện cho một vùng bộ nhớ được gắn hậu thuẫn bởi tệp trên đĩa hoặc tệp phân trang hệ thống (*paging file*), có thể ánh xạ (*map / project*) vào không gian địa chỉ ảo của một hay nhiều tiến trình. Windows dùng Section Object cho cả thao tác **memory-mapped file I/O** (`CreateFileMapping` / `MapViewOfFile`) lẫn cơ chế bộ nhớ đệm **`\KnownDlls`** trong Object Manager — nơi lưu sẵn các bản ánh xạ của các DLL hệ thống trọng yếu (như `ntdll.dll`) để tăng tốc khởi tạo tiến trình và bảo vệ tính toàn vẹn.

---

## 1. So sánh File Mapping và đọc file thô (Raw File I/O) trên tệp PE

Khi một chương trình user-mode cần đọc nội dung của một tệp PE trên đĩa (như `C:\Windows\System32\ntdll.dll`), Windows cung cấp hai mô hình truy cập hoàn toàn khác nhau:

1. **Đọc tệp thô (`CreateFile` + `ReadFile`):** Đọc từng byte liên tiếp từ ổ đĩa vào vùng đệm heap. Bộ đệm thu được giữ nguyên **bố cục trên đĩa (*on-disk layout*)**, trong đó các section nằm tại offset `PointerToRawData` căn theo `FileAlignment` (thường là `0x400` / 1.024 byte; xem [[Portable Executable (PE) Format and Export Address Table (EAT)]]).
2. **Ánh xạ ảnh PE (`CreateFileMapping` + `MapViewOfFile`):** Yêu cầu Windows Memory Manager dựng một Section Object từ file handle và ánh xạ một khung nhìn (*view*) vào bộ nhớ ảo tiến trình. Khi bật cờ ánh xạ ảnh PE, nhân tự động phân tích PE Header và giãn mọi section về đúng **`VirtualAddress`** theo `SectionAlignment` (thường là `0x1000` / 4.096 byte).

```mermaid
flowchart LR
    Disk["Tệp PE trên đĩa<br/>(.text tại File Offset 0x400)"]
    Disk -- "ReadFile()" --> Raw["Bộ đệm Heap (Raw Disk Layout)<br/>.text ở +0x400 (hoặc +0x1000 tùy build)"]
    Disk -- "CreateFileMapping (PAGE_READONLY + SEC_IMAGE_NO_EXECUTE)<br/>MapViewOfFile (FILE_MAP_READ)" --> Mapped["Khung nhìn đã ánh xạ (Memory Layout)<br/>.text nằm đúng VirtualAddress (+0x1000)<br/>Không kích hoạt PsSetLoadImageNotifyRoutine"]
```

---

## 2. `SEC_IMAGE` vs. `SEC_IMAGE_NO_EXECUTE` và Kernel Image Callbacks

Khi ánh xạ một ảnh PE bằng `CreateFileMappingA` / `CreateFileMappingW`, cờ thuộc tính cấp phát tạo ra khác biệt lớn về cả bố cục bộ nhớ lẫn telemetry tầng nhân:

| Cờ thuộc tính | Giá trị Hex | Bố cục căn chỉnh | Kích hoạt `PsSetLoadImageNotifyRoutine`? | Cho phép thực thi mã? |
| :--- | :--- | :--- | :---: | :---: |
| **`SEC_COMMIT`** *(ánh xạ dữ liệu mặc định)* | `0x08000000` | Raw file layout (`0x400`) | Không | Không |
| **`SEC_IMAGE`** | `0x01000000` | PE Section Alignment (`0x1000`) | **Có** | Có |
| **`SEC_IMAGE_NO_EXECUTE`** | `0x11000000` | PE Section Alignment (`0x1000`) | **Không** | Không (chỉ đọc dữ liệu) |

### Ý nghĩa của `SEC_IMAGE_NO_EXECUTE`
Các driver bảo mật ở tầng nhân thường đăng ký callback qua **`PsSetLoadImageNotifyRoutine`** để được nhân thông báo mỗi khi một ảnh PE thực thi được nạp vào tiến trình.

Từ **Windows 8 / Windows Server 2012**, Microsoft bổ sung cờ **`SEC_IMAGE_NO_EXECUTE`** (`0x11000000`, bắt buộc đi kèm `PAGE_READONLY`) nhằm cho phép các công cụ kiểm tra/chẩn đoán ánh xạ tệp PE theo đúng bố cục bộ nhớ ảo (`VirtualAddress` = `0x1000`) chỉ để đọc dữ liệu mà không báo với hệ điều hành rằng một module thực thi vừa được nạp. Nhờ đó, cờ này **không kích hoạt callback `PsSetLoadImageNotifyRoutine`**.

### Ví dụ mã C++ ánh xạ tệp PE bằng `SEC_IMAGE_NO_EXECUTE`

```cpp
// Ánh xạ tệp PE từ đĩa theo bố cục Section Alignment (0x1000) ở chế độ chỉ đọc phi thực thi
PVOID MapPeImageReadOnly(LPCSTR szFilePath, HANDLE* phFileOut, HANDLE* phSectionOut) {
    HANDLE hFile = CreateFileA(
        szFilePath, GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr
    );
    if (hFile == INVALID_HANDLE_VALUE) return nullptr;

    // SEC_IMAGE_NO_EXECUTE yêu cầu kết hợp với PAGE_READONLY
    HANDLE hSection = CreateFileMappingA(
        hFile, nullptr, PAGE_READONLY | SEC_IMAGE_NO_EXECUTE, 0, 0, nullptr
    );
    if (!hSection) {
        CloseHandle(hFile);
        return nullptr;
    }

    PVOID pMappedView = MapViewOfFile(hSection, FILE_MAP_READ, 0, 0, 0);
    *phFileOut    = hFile;
    *phSectionOut = hSection;
    return pMappedView; // Nhớ gọi UnmapViewOfFile + CloseHandle sau khi dùng xong
}
```

---

## 3. Windows Object Manager và thư mục `\KnownDlls`

Mọi tài nguyên nhân có tên trên Windows (thiết bị, liên kết tượng trưng, sự kiện, mutex, section object) đều nằm trong một không gian tên phân cấp do **Windows Object Manager** quản lý (có thể xem trực quan bằng công cụ Sysinternals **WinObj**).

Trong giai đoạn khởi động sớm, tiến trình **Session Manager Subsystem (`smss.exe`)** đọc khóa Registry:

```text
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs
```

Với từng DLL hệ thống trong danh sách đó (`ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, `advapi32.dll`, `user32.dll`...), `smss.exe` mở tệp chuẩn từ `C:\Windows\System32`, tạo một **Section Object** cố định và đăng ký vào thư mục **`\KnownDlls`** (64-bit) hoặc **`\KnownDlls32`** (WoW64 32-bit).

### Hai mục đích kiến trúc của `\KnownDlls`
1. **Tối ưu hiệu năng:** Mọi tiến trình mới tạo ánh xạ trực tiếp từ Section Object dựng sẵn trong RAM thay vì lặp đi lặp lại việc mở và phân tích tệp trên đĩa.
2. **Bảo vệ Search Order:** Vì `\KnownDlls` được tra cứu **trước** thư mục chứa file `.exe` trong [[Windows DLL Search Order and SafeDllSearchMode]], không thể đặt bản giả của `kernel32.dll` hay `ntdll.dll` cạnh ứng dụng để sideload.

---

## 4. Truy cập `\KnownDlls` bằng Native API `NtOpenSection`

Một chi tiết lập trình rất dễ vấp phải là hàm Win32 **`OpenFileMappingA` / `OpenFileMappingW` sẽ báo lỗi `ERROR_BAD_PATHNAME` (`161`)** khi truyền vào chuỗi `L"\\KnownDlls\\ntdll.dll"`.

Lý do là lớp bọc Win32 tự động chèn tiền tố `\BaseNamedObjects\` vào trước tên đối tượng, giới hạn hàm Win32 trong vùng bộ nhớ dùng chung của phiên người dùng. Để mở trực tiếp các thư mục gốc của Object Manager như `\KnownDlls`, chương trình phải gọi [[Windows Native API and Virtual Memory Protections|Native API]] **`NtOpenSection`**:

```cpp
// Khai báo nguyên mẫu hàm Native API NtOpenSection
using fnNtOpenSection = NTSTATUS(NTAPI*)(
    PHANDLE SectionHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes
);

PVOID MapKnownDllReadOnly(LPCWSTR wszKnownDllPath) {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    auto pNtOpenSection = reinterpret_cast<fnNtOpenSection>(
        GetProcAddress(hNtdll, "NtOpenSection")
    );

    // 1. Khởi tạo UNICODE_STRING (vd: L"\\KnownDlls\\ntdll.dll")
    UNICODE_STRING uSectionName = {};
    uSectionName.Buffer        = const_cast<PWSTR>(wszKnownDllPath);
    uSectionName.Length        = static_cast<USHORT>(wcslen(wszKnownDllPath) * sizeof(WCHAR));
    uSectionName.MaximumLength = uSectionName.Length + sizeof(WCHAR);

    // 2. Điền OBJECT_ATTRIBUTES không phân biệt hoa/thường
    OBJECT_ATTRIBUTES objAttr = {};
    InitializeObjectAttributes(&objAttr, &uSectionName, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    // 3. Mở handle Section Object với quyền SECTION_MAP_READ
    HANDLE hSection = nullptr;
    NTSTATUS status = pNtOpenSection(&hSection, SECTION_MAP_READ, &objAttr);
    if (!NT_SUCCESS(status) || !hSection) return nullptr;

    // 4. Ánh xạ khung nhìn chỉ đọc (đã căn sẵn VirtualAddress 0x1000)
    PVOID pView = MapViewOfFile(hSection, FILE_MAP_READ, 0, 0, 0);
    CloseHandle(hSection);
    return pView;
}
```

Vì `\KnownDlls\ntdll.dll` được hệ điều hành tạo ra từ lúc khởi động máy (trước khi bất kỳ DLL giám sát user-mode nào can thiệp), khung nhìn trả về từ `MapViewOfFile` là một **ảnh `ntdll.dll` nguyên vẹn, đã căn chỉnh bộ nhớ (`0x1000`)** mà không phát sinh thao tác `CreateFile` đọc ổ đĩa.

---

## 5. Góc nhìn phòng thủ và Telemetry

- **Giám sát handle đối tượng nhân:** Hành vi mở `\KnownDlls\ntdll.dll` trực tiếp từ mã ứng dụng (bên ngoài quy trình nạp chuẩn `LdrLoadDll`) là tín hiệu bất thường có thể ghi nhận qua kiểm toán handle nhân và ETW.
- **Tương quan hành vi File Mapping:** Dù `SEC_IMAGE_NO_EXECUTE` không gọi `PsSetLoadImageNotifyRoutine`, các driver minifilter hệ thống tệp (`FltRegisterFilter`) vẫn thấy đầy đủ yêu cầu `IRP_MJ_CREATE` mở `C:\Windows\System32\ntdll.dll`, đặc biệt khi đi liền sau đó là lệnh đổi quyền bộ nhớ (`VirtualProtect`) lên vùng `.text` của `ntdll.dll`.

---

## Liên kết liên quan
- [[NTDLL Unhooking]]
- [[Windows Native API and Virtual Memory Protections]]
- [[Portable Executable (PE) Format and Export Address Table (EAT)]]
- [[Windows DLL Search Order and SafeDllSearchMode]]

---
title: "Portable Executable (PE) Format"
aliases:
  - PE Format
  - PE Header
  - RVA
  - Relative Virtual Address
  - IMAGE_SECTION_HEADER
  - Section Alignment
  - File Alignment
  - IAT
  - Import Address Table
  - TimeDateStamp
  - SizeOfImage
tags:
  - cyber-security
  - windows-internals
  - binary-analysis
  - pe-format
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Export Address Table (EAT)]]"
  - "[[Hell's Gate]]"
  - "[[NTDLL Unhooking]]"
  - "[[DLL Sideloading and DLL Proxying]]"
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
  - "[[MFC Satellite DLLs]]"
  - "[[Process Environment Block (PEB)]]"
  - "[[Windows Section Objects - File Mapping]]"
  - "[[Microsoft Symbol Server - Winbindex]]"
---

# Định dạng Portable Executable (PE)

> [!abstract] Định nghĩa
> **Portable Executable (PE)** là định dạng tệp nhị phân chuẩn cho file thực thi (`.exe`), thư viện liên kết động (`.dll`) và trình điều khiển nhân (`.sys`) trên Windows. Hiểu rõ hệ thống địa chỉ tương đối (**RVA**), cấu trúc DOS/NT Headers, bảng phân vùng (**`IMAGE_SECTION_HEADER`**), sự khác biệt căn chỉnh giữa đĩa (`FileAlignment`) với bộ nhớ (`SectionAlignment`), và **Import Address Table (IAT)** là nền tảng cho phân tích tĩnh, dịch ngược và thao tác bộ nhớ trên Windows.

---

## 1. Virtual Address (VA) và Relative Virtual Address (RVA)

Vì cơ chế **ASLR** nạp module tại các địa chỉ nền khác nhau, các header PE lưu **Relative Virtual Address (RVA)** — độ lệch byte tính từ địa chỉ nền module:

$$\text{VA} = \text{ModuleBase} + \text{RVA}$$

- **`ModuleBase` (`DllBase`)**: Địa chỉ ảo bắt đầu của ảnh PE trong bộ nhớ (vd: lấy qua [[Process Environment Block (PEB)|PEB Traversal]]).
- **`RVA`**: Trong C/C++, luôn ép `ModuleBase` sang con trỏ 1 byte (`PBYTE` / `uint8_t*`) trước khi cộng `RVA` để tránh phép cộng nhân tỷ lệ (*scaled pointer arithmetic*).

---

## 2. Cấu trúc phân tầng của PE Headers

1. **DOS Header (`IMAGE_DOS_HEADER`):** Tại offset `0`. Kiểm tra `e_magic == IMAGE_DOS_SIGNATURE` (`0x5A4D` / `"MZ"`), đọc `e_lfanew` trỏ tới NT Headers.
2. **NT Headers (`IMAGE_NT_HEADERS`):** Tại `ModuleBase + e_lfanew`. Kiểm tra `Signature == IMAGE_NT_SIGNATURE` (`0x00004550` / `"PE\0\0"`):
   - **`FileHeader` (`IMAGE_FILE_HEADER`):** Chứa kiến trúc máy, `NumberOfSections`, và **`TimeDateStamp`** (dùng cùng `SizeOfImage` để tra cứu [[Microsoft Symbol Server - Winbindex]]).
   - **`OptionalHeader` (`IMAGE_OPTIONAL_HEADER`):** Bắt buộc với mọi `.exe`/`.dll`, chứa:
     - **`AddressOfEntryPoint`**: RVA điểm vào thực thi (với resource-only DLL hợp lệ thường bằng `0`; xem [[MFC Satellite DLLs]]).
     - **`BaseOfCode` & `SizeOfCode`**: Offset và kích thước vùng mã chính (`.text`).
     - **`SizeOfImage`**: Tổng kích thước ảnh PE sau khi ánh xạ vào RAM (làm tròn theo `SectionAlignment`).
     - **`SectionAlignment` & `FileAlignment`**: Bội số căn chỉnh trong RAM so với trên ổ đĩa.
     - **`DataDirectory[16]`**: 16 bảng dữ liệu trọng yếu — phần tử `0` trỏ tới [[Export Address Table (EAT)]] và phần tử `1` trỏ tới **Import Directory / IAT**.

---

## 3. Các PE Section và chênh lệch Alignment trên đĩa vs. trong bộ nhớ

Ngay sau `IMAGE_NT_HEADERS` là mảng **`IMAGE_SECTION_HEADER`** (truy cập qua macro `IMAGE_FIRST_SECTION(pNtHeaders)`) mô tả `.text`, `.rdata`, `.data`, `.rsrc`, `.reloc`:

| Trường dữ liệu | Ngữ cảnh | Ý nghĩa |
| :--- | :--- | :--- |
| **`Name[8]`** | Cả hai | Tối đa 8 byte ASCII đặt tên section (vd: `".text\0\0\0"`). |
| **`VirtualAddress`** | Trong bộ nhớ (Mapped) | RVA nơi section bắt đầu sau khi ánh xạ (thường **`0x1000` / 4.096 byte**). |
| **`Misc.VirtualSize`** | Trong bộ nhớ (Mapped) | Kích thước thực (chưa đệm) của section trong RAM. |
| **`PointerToRawData`** | Trên đĩa (Raw File) | Offset byte trên đĩa căn theo `FileAlignment` (thường **`0x400` / 1.024 byte** hoặc `0x200`; một số build đặt `.text` ở `0x1000`). |
| **`SizeOfRawData`** | Trên đĩa (Raw File) | Kích thước section trên đĩa. |

```mermaid
flowchart LR
    subgraph Disk ["File PE thô trên đĩa (ReadFile / tải HTTP)"]
        D1["0x0000: PE Headers<br/>(DOS + NT + Section Headers)"]
        D2["0x0400 (1.024 B): Section .text<br/>(PointerToRawData)"]
        D3["Các section tiếp theo<br/>(căn theo FileAlignment)"]
        D1 --- D2 --- D3
    end

    subgraph Mem ["Ảnh PE đã ánh xạ vào RAM (OS Loader / SEC_IMAGE)"]
        M1["+0x0000: PE Headers<br/>(Đệm tròn 1 trang nhớ = 4.096 B)"]
        M2["+0x1000 (4.096 B): Section .text<br/>(VirtualAddress, trang RX)"]
        M3["Các section tiếp theo<br/>(căn theo SectionAlignment)"]
        M1 --- M2 --- M3
    end

    D2 -- "Chênh lệch = 0x1000 - 0x0400<br/>(3.072 byte đệm)" --> M2
```

- Ánh xạ bằng Windows Loader hoặc [[Windows Section Objects - File Mapping|`SEC_IMAGE` / `SEC_IMAGE_NO_EXECUTE`]] tự giãn section về đúng `VirtualAddress` (`0x1000`).
- Đọc tệp thô bằng `ReadFile` hoặc tải HTTP từ [[Microsoft Symbol Server - Winbindex]] giữ nguyên bố cục đĩa (`PointerToRawData` = `0x400` / `0x1000`) — điểm cần xử lý kỹ trong [[NTDLL Unhooking]].

### Ví dụ mã C++ duyệt `IMAGE_SECTION_HEADER` tìm section `.text`
```cpp
PIMAGE_DOS_HEADER pDosHdr = reinterpret_cast<PIMAGE_DOS_HEADER>(pModuleBase);
PIMAGE_NT_HEADERS pNtHdrs = reinterpret_cast<PIMAGE_NT_HEADERS>(
    reinterpret_cast<PBYTE>(pModuleBase) + pDosHdr->e_lfanew
);

PIMAGE_SECTION_HEADER pSection = IMAGE_FIRST_SECTION(pNtHdrs);
for (WORD i = 0; i < pNtHdrs->FileHeader.NumberOfSections; i++) {
    // So sánh 4 byte đầu không phân biệt hoa/thường với ".tex" (little-endian: 'xet.')
    if ((*(reinterpret_cast<PULONG>(pSection[i].Name)) | 0x20202020) == 'xet.') {
        PVOID pTextVirtualAddr  = reinterpret_cast<PBYTE>(pModuleBase) + pSection[i].VirtualAddress;
        DWORD dwTextVirtualSize = pSection[i].Misc.VirtualSize;
        DWORD dwTextRawOffset   = pSection[i].PointerToRawData;
        break;
    }
}
```

---

## 4. Import Directory, IAT và Import by Ordinal

Mục `DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]` trỏ tới mảng `IMAGE_IMPORT_DESCRIPTOR` đại diện cho từng DLL phụ thuộc:
1. **Import Lookup Table (ILT / `OriginalFirstThunk`):** Liệt kê mọi ký hiệu cần nhập.
2. **Import Address Table (IAT / `FirstThunk`):** Khi nạp tiến trình, Windows Loader tìm DLL theo [[Windows DLL Search Order]] và ghi đè địa chỉ ảo thực tế của từng hàm vào IAT.
3. **Import by Name vs. Import by Ordinal:** Bit cao nhất của `IMAGE_THUNK_DATA` (`IMAGE_ORDINAL_FLAG64` / `32`) quyết định nhập theo chuỗi ASCII (vd: `curl_easy_init`) hay chỉ số ordinal thuần (vd: `Ordinal 4` của `msdtctm.dll`). Công cụ `dumpbin /IMPORTS <binary>` hiển thị toàn bộ thông tin này phục vụ [[DLL Sideloading and DLL Proxying]].

---

## Liên kết liên quan
- [[Export Address Table (EAT)]]
- [[Hell's Gate]]
- [[NTDLL Unhooking]]
- [[DLL Sideloading and DLL Proxying]]
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]
- [[MFC Satellite DLLs]]
- [[Process Environment Block (PEB)]]
- [[Windows Section Objects - File Mapping]]
- [[Microsoft Symbol Server - Winbindex]]

---
title: "DLL Export Mechanisms"
aliases:
  - dllexport
  - Export by Ordinal
  - Linker Export Forwarding
  - Manual Forwarding
  - DLL Export
tags:
  - cyber-security
  - windows-internals
  - pe-format
  - compilers
  - dll-loading
  - concept-note
type: concept
created: 2026-12-09
related:
  - "[[Module-Definition (.def) Files]]"
  - "[[DLL Sideloading and DLL Proxying]]"
  - "[[Export Address Table (EAT)]]"
  - "[[Name Mangling - Symbol Decoration]]"
  - "[[Windows x64 Calling Convention]]"
---

# Cơ chế DLL Export và Export Forwarding

> [!abstract] Định nghĩa
> Để chương trình ngoài có thể gọi hàm bên trong mình, một Dynamic Link Library (DLL) phải công bố các ký hiệu đó vào [[Export Address Table (EAT)]]. Trên trình biên dịch MSVC, ngoài [[Module-Definition (.def) Files|tệp `.def`]], lập trình viên sử dụng **`__declspec(dllexport)`** (xuất hàm trực tiếp) và chỉ thị **`#pragma comment(linker, "/export:...")`** (**Linker Export Forwarding**) — hai trụ cột triển khai kỹ thuật [[DLL Sideloading and DLL Proxying|DLL Proxying]].

---

## 1. Export theo tên (By Name) và Export theo chỉ số (By Ordinal)

Mọi hàm xuất ra trong `IMAGE_EXPORT_DIRECTORY` đều mang một chỉ số 16-bit gọi là **ordinal** (bắt đầu từ `ExportDir.Base`, thường là `1`), có thể đi kèm chuỗi tên ASCII hoặc không:
- **Export by Name:** Chương trình chủ nhập hàm theo tên ASCII (vd: `curl_easy_init`, `DWriteCreateFactory`). Windows Loader tra cứu qua 3 mảng của [[Export Address Table (EAT)]].
- **Export by Ordinal:** Một số binary Windows nhập hàm hoàn toàn bằng số ordinal mà không lưu tên hàm (vd: `msdtc.exe` nhập `DtcMainExt` từ `msdtctm.dll` duy nhất ở **Ordinal 4**). Vì `__declspec(dllexport)` luôn gán ordinal tuần tự từ `1`, trường hợp ordinal tùy ý bắt buộc phải dùng [[Module-Definition (.def) Files]].

---

## 2. `__declspec(dllexport)` và `#pragma comment(linker, ...)`

### 2.1 Xuất hàm trực tiếp bằng `extern "C" __declspec(dllexport)`
```cpp
extern "C" __declspec(dllexport) HRESULT WINAPI DWriteCreateFactory(
    DWRITE_FACTORY_TYPE factoryType,
    REFIID iid,
    IUnknown** factory
) {
    // Thực thi logic bổ sung + chuyển tiếp thủ công (Manual Forwarding)...
}
```
Luôn cần **`extern "C"`** trong C++ để tránh [[Name Mangling - Symbol Decoration|C++ Name Mangling]] làm sai lệch tên hàm ghi vào EAT.

### 2.2 Chuyển tiếp bằng `#pragma comment(linker, ...)` (Linker Export Forwarding)
MSVC cho phép nhúng thẳng tham số `/export:` vào mã C/C++ mà không cần tạo file `.def` riêng:

```cpp
// Chuyển tiếp pass-through sang DLL gốc đã đổi tên ("gup.dll") kèm đúng ordinal
#pragma comment(linker, "/export:curl_easy_setopt=gup.curl_easy_setopt,@14")
#pragma comment(linker, "/export:curl_easy_perform=gup.curl_easy_perform,@11")
#pragma comment(linker, "/export:curl_easy_cleanup=gup.curl_easy_cleanup,@3")
```

Cú pháp: `/export:<TênHàmXuất>=<TênModuleĐích>.<TênHàmĐích>,@<Ordinal>` (bỏ đuôi `.dll` ở `<TênModuleĐích>`).

---

## 3. So sánh Linker Export Forwarding và Manual Forwarding

```mermaid
flowchart LR
    Host["File thực thi chủ<br/>(vd: GUP.exe)"]
    Host -- "Gọi hàm đi thẳng (pass-through)<br/>(vd: curl_easy_setopt)" --> EAT["EAT của Proxy DLL<br/>Chuỗi Forwarder:<br/>'gup.curl_easy_setopt'"]
    EAT -- "Windows Loader nối thẳng IAT<br/>(Không chạy lệnh nào trong Proxy DLL)" --> Orig1["DLL gốc đã đổi tên<br/>(gup.dll::curl_easy_setopt)"]

    Host -- "Gọi hàm có can thiệp<br/>(vd: curl_easy_init)" --> ProxyFn["Hàm C++ trong Proxy DLL<br/>1. Tạo luồng phụ chạy logic riêng<br/>2. LoadLibrary('gup.dll') + GetProcAddress<br/>3. Gọi hàm gốc đúng nguyên bộ tham số"]
    ProxyFn --> Orig2["DLL gốc đã đổi tên<br/>(gup.dll::curl_easy_init)"]
    Orig2 -- "Trả về giá trị gốc" --> Host
```

| Chiến lược chuyển tiếp | Cách cài đặt | Có chạy mã trong Proxy DLL? | Khi nào sử dụng |
| :--- | :--- | :---: | :--- |
| **Linker Export Forwarding** | `#pragma comment(linker, "/export:Foo=Orig.Foo,@N")` hoặc [[Module-Definition (.def) Files\|file `.def`]] | **Không** (OS Loader trỏ thẳng IAT sang DLL đích) | Mọi hàm phụ trợ không cần can thiệp nhưng ứng dụng chủ vẫn cần gọi. |
| **Manual Forwarding** | `extern "C" __declspec(dllexport)` khớp nguyên mẫu hàm + `LoadLibrary`/`GetProcAddress` | **Có** | Hàm mục tiêu duy nhất cần thực thi logic bổ sung trước khi gọi tiếp hàm gốc. |

### Yêu cầu khớp nguyên mẫu hàm (Signature Accuracy)
Để Manual Forwarding không làm hỏng stack hay thanh ghi (xem [[Windows x64 Calling Convention]]), hàm bọc bắt buộc khớp tuyệt đối quy ước gọi hàm, tham số và kiểu trả về của API gốc:

```cpp
using fnDWriteCreateFactory = HRESULT(WINAPI*)(
    DWRITE_FACTORY_TYPE factoryType,
    REFIID iid,
    IUnknown** factory
);
```

Danh sách toàn bộ tên hàm và ordinal của DLL gốc thường được trích xuất bằng `dumpbin /EXPORTS <target.dll>`.

---

## Liên kết liên quan
- [[Module-Definition (.def) Files]]
- [[DLL Sideloading and DLL Proxying]]
- [[Export Address Table (EAT)]]
- [[Name Mangling - Symbol Decoration]]
- [[Windows x64 Calling Convention]]

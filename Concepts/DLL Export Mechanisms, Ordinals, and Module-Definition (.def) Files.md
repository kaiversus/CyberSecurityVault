---
title: "DLL Export Mechanisms, Ordinals, and Module-Definition (.def) Files"
aliases:
  - Module-Definition File
  - DEF File
  - Export by Ordinal
  - Import by Ordinal
  - dllexport
  - Linker Export Forwarding
  - dumpbin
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
  - "[[DLL Sideloading and DLL Proxying]]"
  - "[[Portable Executable (PE) Format and Export Address Table (EAT)]]"
  - "[[Name Mangling, extern C, and MASM Integration]]"
  - "[[DLL Loader Lock and DllMain Constraints]]"
---

# Cơ chế DLL Export, Ordinal và tệp Module-Definition (`.def`)

> [!abstract] Định nghĩa
> Để các chương trình ngoài có thể gọi hàm bên trong mình, một Dynamic Link Library (DLL) phải công bố các ký hiệu đó vào [[Portable Executable (PE) Format and Export Address Table (EAT)|Export Address Table (EAT)]]. Bộ công cụ Microsoft Visual C++ (MSVC) hỗ trợ 3 cơ chế khai báo export — **`__declspec(dllexport)`**, **tệp Module-Definition (`.def`)**, và **chỉ thị trình liên kết `#pragma comment(linker, "/export:...")`** — đáp ứng đầy đủ cả export theo tên, gán số thứ tự (**ordinal**) tường minh, và **Linker Export Forwarding** (nền tảng của [[DLL Sideloading and DLL Proxying|DLL Proxying]]).

---

## 1. Export theo tên (By Name) và Export theo chỉ số (By Ordinal)

Mọi hàm được xuất trong `IMAGE_EXPORT_DIRECTORY` của DLL đều có một số thứ tự 16-bit gọi là **ordinal** (bắt đầu từ `ExportDir.Base`, thường là `1`), và có thể đi kèm hoặc không đi kèm chuỗi tên ASCII:

- **Import/Export by Name:** Chương trình chủ lưu tên ASCII của hàm trong Import Table (vd: `curl_easy_init`, `DWriteCreateFactory`). Trình nạp Windows tra cứu qua 3 mảng `AddressOfNames` -> `AddressOfNameOrdinals` -> `AddressOfFunctions`.
- **Import/Export by Ordinal:** Để tiết kiệm dung lượng hoặc ẩn tên API nội bộ, một số binary Windows nhập hàm **hoàn toàn bằng số ordinal** mà không chứa tên hàm. Ví dụ khi chạy **`dumpbin /IMPORTS msdtc.exe`**, ta thấy `msdtc.exe` nhập hàm `DtcMainExt` từ `msdtctm.dll` duy nhất dưới dạng **Ordinal 4**.

> [!warning] Vì sao `__declspec(dllexport)` không xử lý được Ordinal không liên tiếp?
> Khi lập trình viên chỉ xuất một hàm bằng `extern "C" __declspec(dllexport)`, trình liên kết MSVC mặc định gán cho nó **Ordinal 1**. Nếu file thực thi chủ đòi hỏi đúng **Ordinal 4**, trình nạp Windows sẽ báo lỗi không tìm thấy ordinal 4 và dừng tiến trình ngay lập tức trước khi bất kỳ dòng code nào kịp chạy.

---

## 2. Ba cơ chế khai báo DLL Export trong MSVC

### 2.1 Dùng `__declspec(dllexport)` kết hợp `extern "C"`

Cách ngắn gọn nhất là gắn trực tiếp thuộc tính export lên định nghĩa hàm trong mã C++:

```cpp
extern "C" __declspec(dllexport) HRESULT WINAPI DWriteCreateFactory(
    DWRITE_FACTORY_TYPE factoryType,
    REFIID iid,
    IUnknown** factory
) {
    // Thực thi logic bổ sung + chuyển tiếp thủ công (manual forwarding)...
}
```

- **Ưu điểm:** Không cần file cấu hình phụ; phù hợp nhất với các hàm nhập theo tên. Luôn cần **`extern "C"`** trong C++ để tránh [[Name Mangling, extern C, and MASM Integration|C++ Name Mangling]] làm sai lệch tên hàm trong EAT.
- **Nhược điểm:** Không tự chỉ định được số ordinal tùy ý (như `@4`) và không tạo được mục chuyển tiếp thuần (*forwarded export*).

### 2.2 Dùng tệp Module-Definition (`.def`)

**Module-Definition (`.def`) file** là tệp văn bản truyền vào trình liên kết (*Project Properties -> Linker -> Input -> Module Definition File*), cho phép kiểm soát tuyệt đối tên hàm, số ordinal tường minh, chế độ `NONAME` (chỉ xuất ordinal) và chuyển tiếp hàm:

```def
LIBRARY msdtctm
EXPORTS
    DtcMainExt @4
```

- **`LIBRARY <tên>`:** Khai báo tên module nội bộ lưu trong EAT.
- **`EXPORTS`:** Liệt kê các hàm xuất ra. Hậu tố **`@4`** ép trình liên kết gắn chính xác `DtcMainExt` vào **Ordinal 4** trong EAT, thỏa mãn yêu cầu của các tiến trình import theo ordinal như `msdtc.exe`.

### 2.3 Dùng chỉ thị Linker `#pragma comment(linker, ...)`

MSVC cho phép nhúng thẳng tham số `/export:` vào mã nguồn C/C++ mà không cần tạo file `.def` riêng — đây là kỹ thuật chuẩn mực nhất để triển khai **Linker Export Forwarding**:

```cpp
// Chuyển tiếp trực tiếp các hàm không cần can thiệp sang DLL gốc đã đổi tên ("gup.dll") kèm đúng ordinal
#pragma comment(linker, "/export:curl_easy_setopt=gup.curl_easy_setopt,@14")
#pragma comment(linker, "/export:curl_easy_perform=gup.curl_easy_perform,@11")
#pragma comment(linker, "/export:curl_easy_cleanup=gup.curl_easy_cleanup,@3")
```

Cấu trúc cú pháp:
- `/export:<TênHàmXuất>=<TênModuleĐích>.<TênHàmĐích>,@<Ordinal>`
- `<TênModuleĐích>` bỏ phần mở rộng `.dll` (ví dụ `gup` sẽ tự phân giải tới `gup.dll`).

---

## 3. So sánh Linker Export Forwarding và Manual Forwarding

Trong [[DLL Sideloading and DLL Proxying|DLL Proxying]], một Proxy DLL đứng trung gian giữa file thực thi chủ và DLL gốc đã đổi tên (ví dụ `libcurl.dll` gốc đổi tên thành `gup.dll`). Để ứng dụng chủ chạy trơn tru 100% mà không phải viết lại hàng chục hàm, hai kỹ thuật chuyển tiếp được phối hợp với nhau:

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
| **Linker Export Forwarding** | `#pragma comment(linker, "/export:Foo=Orig.Foo,@N")` hoặc file `.def` | **Không** (OS Loader trỏ thẳng IAT tới DLL đích) | Mọi hàm phụ trợ không cần can thiệp nhưng ứng dụng chủ vẫn cần gọi. |
| **Manual Forwarding** | `extern "C" __declspec(dllexport)` khớp chính xác nguyên mẫu hàm + `LoadLibrary`/`GetProcAddress` | **Có** | Hàm mục tiêu duy nhất cần thực thi logic bổ sung trước khi gọi tiếp hàm gốc. |

### Yêu cầu khớp nguyên mẫu hàm (Signature Accuracy) trong Manual Forwarding
Để Manual Forwarding trả quyền điều khiển sạch sẽ mà không làm hỏng ngăn xếp hay thanh ghi (xem [[Windows x64 Calling Convention and Syscall ABI]]), hàm bọc trong Proxy DLL **bắt buộc phải khớp tuyệt đối** quy ước gọi hàm, số lượng/kiểu tham số và kiểu trả về của API gốc. Ví dụ với hàm `DWriteCreateFactory` của DirectWrite:

```cpp
// Định nghĩa kiểu con trỏ hàm khớp nguyên bản với DirectWrite COM API
using fnDWriteCreateFactory = HRESULT(WINAPI*)(
    DWRITE_FACTORY_TYPE factoryType,
    REFIID iid,
    IUnknown** factory
);
```

Danh sách toàn bộ tên hàm và ordinal cần sinh lệnh `#pragma` thường được lấy nhanh bằng lệnh `dumpbin /EXPORTS <target.dll>` hoặc script Python phân tích trực tiếp bảng EAT.

---

## Liên kết liên quan
- [[DLL Sideloading and DLL Proxying]]
- [[Portable Executable (PE) Format and Export Address Table (EAT)]]
- [[Name Mangling, extern C, and MASM Integration]]
- [[DLL Loader Lock and DllMain Constraints]]
- [[Windows x64 Calling Convention and Syscall ABI]]

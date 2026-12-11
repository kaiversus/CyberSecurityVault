---
title: "COM Surrogate (dllhost.exe)"
aliases:
  - COM Surrogate
  - dllhost.exe
  - DllSurrogate
  - AppID
tags:
  - cyber-security
  - windows-internals
  - com
  - process-management
  - edr-telemetry
  - concept-note
type: concept
created: 2026-12-10
related:
  - "[[Windows Component Object Model (COM)]]"
  - "[[COM Callable Wrapper (CCW)]]"
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
---

# COM Surrogate (`dllhost.exe`)

> [!abstract] Định nghĩa
> **COM Surrogate** là cơ chế kiến trúc của Windows cho phép một COM Server dạng DLL (`InprocServer32` — vốn mặc định chạy chung không gian nhớ với tiến trình gọi) được nạp và thực thi **bên trong một tiến trình vật chủ cô lập riêng biệt là `C:\Windows\System32\dllhost.exe`**. Khi khóa đăng ký `{CLSID}` khai báo liên kết tới một **`AppId`** có cấu hình `DllSurrogate`, dịch vụ hệ thống DCOM (`svchost.exe`) tự động khởi tạo `dllhost.exe` làm tiến trình con của `svchost.exe` — mang lại sự cô lập lỗi nhưng cũng thường bị lạm dụng để **tách chuỗi tiến trình cha-con và ẩn danh nguồn gốc hành vi**.

---

## 1. Cơ chế kích hoạt `dllhost.exe` qua `AppId`

1. Client gọi `CoCreateInstance` (hoặc `CoCreateInstanceEx` với cờ `CLSCTX_LOCAL_SERVER`) cho một `{CLSID}`.
2. Windows COM / DCOM Service Control Manager (**RPCSS / DcomLaunch** chạy trong `svchost.exe`) tra cứu `CLSID\{GUID}` và phát hiện giá trị **`AppId`**.
3. DCOM tra tiếp `AppID\{AppIdGuid}` thấy cấu hình `DllSurrogate` (giá trị chuỗi rỗng `""` chỉ định dùng surrogate mặc định của hệ thống).
4. `svchost.exe` khởi chạy **`dllhost.exe /Processid:{AppIdGuid}`**.
5. `dllhost.exe` nạp DLL mục tiêu (hoặc `mscoree.dll` nếu là .NET assembly; xem [[COM Callable Wrapper (CCW)]]), còn mọi lời gọi phương thức từ client được đóng gói xuyên tiến trình qua **RPC / Marshaling**.

```mermaid
flowchart LR
    Client["Tiến trình gọi<br/>(vd: hpbprndi.exe)"] -- "CoCreateInstance(CLSID)" --> DCOM["Windows DCOM Service<br/>(svchost.exe)"]
    DCOM -- "Phát hiện AppId + DllSurrogate<br/>Spawn tiến trình con hợp lệ" --> Host["dllhost.exe /Processid:{AppId}<br/>(Tiến trình cha là svchost.exe!)"]
    Host -- "Nạp InprocServer32" --> Payload["DLL / mscoree.dll (.NET CLR)<br/>Thực thi tách biệt hoàn toàn"]
```

---

## 2. Ứng dụng thực tế trong Turla Kazuar v3 Loader

Trong [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]], Native Loader tạo **3 đối tượng COM riêng biệt** cùng trỏ tới cầu nối `.NET` (`jtjdypzmb.yqg`), mỗi đối tượng gắn một `AppId` riêng:
- `{D6BCEDD7-8E53-4769-9826-24954C975AAC}` → `svchost.exe -> dllhost.exe` chạy module **`KERNEL`**
- `{045CE7DB-2160-4067-BB86-0D54E20FA95D}` → `svchost.exe -> dllhost.exe` chạy module **`BRIDGE`**
- `{5806CA31-7A57-4125-AC69-4D597BD5FE38}` → `svchost.exe -> dllhost.exe` chạy module **`WORKER`**

**Lợi ích vận hành phía tấn công:**
- **Cắt đứt quan hệ cha-con (*Parent-Child Attribution Break*):** Mọi kết nối C2, ghi đĩa và quét AV đều xuất phát từ `dllhost.exe` có tiến trình cha là `svchost.exe`, không liên kết trực tiếp với `hpbprndi.exe`.
- **Cô lập lỗi (*Fault Isolation*):** Một module bị dừng không làm sập hai module còn lại.

---

## 3. Góc nhìn phòng thủ và Phát hiện (Detection Engineering)

- **Giám sát dòng lệnh `/Processid:{GUID}` (Sysmon Event ID 1):** Đối chiếu `{GUID}` trong dòng lệnh `dllhost.exe` với Registry để phát hiện các `CLSID` / `AppId` vừa mới tạo trong `HKCU\Software\Classes` hoặc không thuộc nhà phát hành Microsoft.
- **Bất thường `dllhost.exe` nạp .NET CLR và kết nối mạng (Sysmon Event ID 7 & 3):** Tiến trình `dllhost.exe` tải `mscoree.dll`/`clr.dll` từ đường dẫn `CodeBase` nằm trong `C:\ProgramData\` rồi mở kết nối HTTPS ra ngoài là tín hiệu xâm nhập có độ tin cậy cực cao.

---

## Liên kết liên quan
- [[Windows Component Object Model (COM)]]
- [[COM Callable Wrapper (CCW)]]
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]

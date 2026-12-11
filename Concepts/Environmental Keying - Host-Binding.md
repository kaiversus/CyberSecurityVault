---
title: "Environmental Keying / Host-Binding"
aliases:
  - Host-Binding
  - Host Binding
  - Environmental Keying
  - Execution Guardrails
  - T1480.001
  - Target-Locked Payload
tags:
  - cyber-security
  - malware-analysis
  - cryptography-and-hashing
  - evasion
  - concept-note
type: concept
created: 2026-12-10
related:
  - "[[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]"
  - "[[Linear Congruential Generator (LCG)]]"
  - "[[Anti-Tampering]]"
---

# Environmental Keying / Host-Binding

> [!abstract] Định nghĩa
> **Environmental Keying** (MITRE ATT&CK **T1480.001**, thuộc nhóm *Execution Guardrails*) là kỹ thuật khóa hóa payload ở tầng mật mã học: khóa giải mã không lưu tĩnh trong file nhị phân mà được **dẫn xuất động từ các thuộc tính của chính môi trường chạy**. **Host-Binding** là dạng chuyên biệt chặt chẽ nhất của Environmental Keying, gắn khóa giải mã trực tiếp với danh tính của một máy chủ (*host*) hoặc tài khoản cụ thể (tên miền AD, tên máy, tên người dùng, mã phần cứng) nhằm làm payload hoàn toàn bất động trong sandbox và ngăn cản phân tích ngoài hiện trường.

---

## 1. Phân biệt Environmental Check và Environmental Keying / Host-Binding

| Tiêu chí so sánh | Environmental Check (Kiểm tra điều kiện) | Environmental Keying / Host-Binding (Khóa hóa mật mã) |
| :--- | :--- | :--- |
| **Cơ chế kỹ thuật** | So sánh điều kiện (`if (hostname != "TARGET") exit();`), rồi giải mã bằng khóa cứng có sẵn. | Đưa trực tiếp thuộc tính môi trường (`Domain + Hostname + Username`) vào KDF/Hash để sinh khóa giải mã. |
| **Khóa giải mã trong tệp** | Có (lưu tĩnh hoặc tính từ hằng số nội bộ). | **Không tồn tại đầy đủ** trong tệp nhị phân. |
| **Khả năng vượt bằng Patching** | Rất dễ: chỉ cần đảo lệnh nhảy có điều kiện (`JNE` -> `JE`) trong debugger. | **Không thể vượt bằng cách vá nhánh nhảy:** chạy sai máy sẽ giải mã ra dữ liệu rác (*garbage bytes*). |
| **Rủi ro lộ mục tiêu (OpSec)** | Cao — tên mục tiêu (hoặc hash dễ dò) phải nằm trong binary. | Thấp — binary không cần lưu tên nạn nhân ở dạng rõ. |

```mermaid
flowchart LR
    Enc["Payload đã mã hóa<br/>(Bất động trên đĩa / trong Sandbox)"] --> KDF["Dẫn xuất khóa mật mã (KDF / Hash)<br/>Key = SHA-256(Salt_Môi_Trường + BaseSeed)<br/>IV  = MD5(Salt_Môi_Trường + BaseSeed)"]
    Env["Thuộc tính môi trường runtime<br/>• AD Domain Name<br/>• Machine / Hostname<br/>• Username / Hardware UUID"] --> KDF
    KDF --> Dec{"Giải mã AES / Stream Cipher<br/>Khớp môi trường mục tiêu?"}
    Dec -- "Đúng Host mục tiêu" --> Valid["Khôi phục PE / .NET Assembly hợp lệ<br/>Nạp phản chiếu (Reflective Load) vào RAM"]
    Dec -- "Sai máy / Sandbox / Máy nhà phân tích" --> Garbage["Giải mã ra byte rác (Key Mismatch)<br/>Lỗi Padding / Inflate -> Dừng an toàn"]
```

---

## 2. Các nguồn thuộc tính Host-Binding phổ biến

1. **Định danh tổ chức (Enterprise Scoping):** Tên miền Active Directory (`USERDNSDOMAIN`, `NetGetJoinInformation`), tên rừng AD — giới hạn thực thi trong phạm vi đúng cơ quan mục tiêu.
2. **Định danh máy và tài khoản cụ thể (Strict Host-Binding):** `ComputerName` (`Environment.MachineName`), `UserName` (`Environment.UserName`), SID, hoặc **Windows DPAPI** (`CryptUnprotectData`).
3. **Định danh phần cứng (Hardware Fingerprinting):** `MachineGuid` (`HKLM\SOFTWARE\Microsoft\Cryptography`), số sê-ri ổ đĩa (`GetVolumeInformation`), SMBIOS UUID, địa chỉ MAC.
4. **Định danh tệp cục bộ:** Đường dẫn cài đặt cố định, khóa Registry hoặc chứng chỉ nội bộ riêng của tổ chức.

---

## 3. Nghiên cứu thực tế: Từ Pelmeni Wrapper (2024) đến Kazuar v3 Loader (2026)

- **Thế hệ 2024 — Pelmeni Wrapper:** Gắn seed giải mã theo *hostname* nạn nhân, nhưng vì dùng [[Linear Congruential Generator (LCG)|`Ranqd1` LCG 32-bit]] yếu và tái sử dụng cho cả tên export lẫn payload nên bị phá khóa ngoại tuyến mà không cần biết hostname.
- **Thế hệ 2026 — Kazuar v3 Stage 2 (`jtjdypzmb.yqg`):** Phương thức công khai `EeseOleAscaUtcent` chuyển sang **AES/Rijndael-CBC (ISO10126 padding) + RAW Inflate** với 3 cờ boolean linh hoạt (`RerenconGewoge` = UserName, `IlutsChpeAutypetm` = DomainName, `StrkGechconDrm` = MachineName):

$$\text{EffectiveSeed} = [\text{DomainName}] \parallel [\text{MachineName}] \parallel [\text{UserName}] \parallel \text{BaseSeed}$$

- **Key (256-bit):** $\text{SHA-256}(\text{EffectiveSeed})$
- **IV (128-bit):** $\text{MD5}(\text{EffectiveSeed})$

*(Trong mẫu tháng 1/2026 của [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]], cả 3 cờ đều tắt nên chỉ dùng `"2337973361"`, nhưng kiến trúc sẵn sàng kích hoạt Host-Binding theo từng mục tiêu giá trị cao mà không cần viết lại loader.)*

---

## 4. Góc nhìn Reverse Engineering và Phòng thủ

1. **Thu thập ngữ cảnh hiện trường (DFIR):** Luôn ghi nhận đầy đủ `Domain`, `ComputerName`, `UserName` và đường dẫn triển khai cùng mẫu binary thu được; nếu thiếu ngữ cảnh, giải mã AES-256 với salt ẩn gần như bất khả thi.
2. **Trích xuất bộ nhớ tại chỗ (Live Memory Dumping):** Khi mẫu chạy trên máy thật (hoặc sandbox giả lập đúng thuộc tính), dump RAM ngay sau bước giải mã/giải nén sẽ bỏ qua hoàn toàn lớp khóa hóa.
3. **Phát hiện hành vi tiền-giải mã:** Theo dõi chuỗi truy vấn thông tin định danh (`Win32_OperatingSystem`, `GetComputerName`/`GetUserName`, `MachineGuid`) đi liền hàm mật mã (`SHA256`/`RijndaelManaged`) và nạp phản chiếu `Assembly.Load(byte[])`.

---

## Liên kết liên quan
- [[Turla Kazuar v3 Loader (Pelmeni Wrapper)]]
- [[Linear Congruential Generator (LCG)]]
- [[Anti-Tampering]]

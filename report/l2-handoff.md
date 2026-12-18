# Ticket Bàn Giao SOC L2 (L2 Escalation Handoff)

- **Mã ticket (mô phỏng):** `INC-BOTSV3-S3-001`
- **Tiêu đề:** Công khai ACL (`AllUsers` `READ`+`WRITE`) trên `s3://frothlywebcode`, phát hiện bên ngoài ghi đè artifact và EC2 nội bộ tải bản bị sửa đổi
- **Mức ưu tiên:** **High (P2)**
- **Người chuyển giao:** SOC Analyst L1
- **Đội tiếp nhận đề xuất:** SOC L2 / Cloud Incident Response (phối hợp Cloud/DevOps Owner & IAM Security)
- **Tài nguyên trọng tâm:** `arn:aws:s3:::frothlywebcode` (Account `622676721278`, Region `us-west-1`) · EC2 `i-0cc93bade2b3cba63` (`54.183.247.244`)
- **Cửa sổ sự cố (UTC):** `2018-08-20T13:01:46Z` – `2018-08-20T14:25:32Z`

---

## 1. Những gì L1 ĐÃ XÁC NHẬN (Direct Evidence)

1. **Mở và đóng ACL công khai có hiệu lực:**
   - `13:01:46Z`: `arn:aws:iam::622676721278:user/bstoll` (IP `107.77.212.175`, `mfaAuthenticated: false`) thêm `AllUsers` (`READ` + `WRITE`) trên `frothlywebcode` (`PutBucketAcl`, `reqID: 487488D003569438` — khớp 1-1 với S3 access log `REST.PUT.ACL` HTTP 200).
   - `13:57:54Z`: Cùng actor/IP thu hồi `AllUsers` (`reqID: 6A18BDBBC85C6E81` — khớp `REST.PUT.ACL` HTTP 200; kích thước ACL quay từ `1765` về `1380` bytes; yêu cầu `PUT` không xác thực lúc `14:15:05Z` bị chặn `403 AccessDenied`).
2. **Truy cập và sửa đổi object từ Internet (không xác thực, requester `-`):**
   - `13:02:44Z`: IP `52.66.146.128` tạo `OPEN_BUCKET_PLEASE_FIX.txt` (HTTP 200, `377` bytes, `reqID: DF1BA98D9E2369B4`). IP này đã dò bucket từ `12:50:02Z`.
   - `13:03:46Z` → `13:04:17Z`: IP `35.182.246.222` đọc `OPEN_BUCKET_PLEASE_FIX.txt`, tải `frothly_html_memcached.tar.gz` (`3.057.116` bytes) rồi **ghi đè** bằng bản lớn hơn (`3.076.532` bytes, tăng `19.416` bytes, HTTP 200, `reqID: 372244DB57196FB9`).
3. **Lan truyền sang hạ tầng nội bộ:**
   - `13:33:35Z`: `EC2InstanceRole/i-0cc93bade2b3cba63` (`54.183.247.244`) tải đúng bản `frothly_html_memcached.tar.gz` bị sửa đổi (`3.076.532` bytes, HTTP 200, `reqID: 1426D8563365859D`).
4. **Hành động khôi phục được ghi nhận sau đó:**
   - `14:19:19Z`: `bstoll` tải lại bản `frothly_html_memcached.tar.gz` có kích thước gốc (`3.057.116` bytes, HTTP 200, `reqID: 00C5B16D6BEF59C4`).
   - `14:23:32Z` & `14:25:32Z`: Hai EC2 instance khác (`i-06fea586f3d3c8ce8`, `i-09cbc261e84259b54`) tải bản `3.057.116` bytes này.
5. **Phạm vi 3 IP ngoài:** `52.66.146.128`, `35.182.246.222`, `54.241.141.120` không xuất hiện trên bucket nào khác hoặc trong CloudTrail (`evidence/1797522416_8.csv`).

---

## 2. Những gì L1 CHƯA XÁC NHẬN (Gaps)

1. **Ý định và tính hợp lệ của `bstoll`:** Chưa có change ticket / xác nhận từ chủ tài nguyên để kết luận việc mở ACL là thao tác nhầm hay tài khoản bị lạm dụng (lưu ý `bstoll` còn có phiên `ConsoleLogin` từ IP khác `157.97.121.132` lúc `09:35:27Z` kèm `UpdateAccessKey` cho `web_admin`).
2. **Tác động thực tế trên EC2 `i-0cc93bade2b3cba63`:** Chưa có host/network telemetry để xác định bản `3.076.532` bytes đã được giải nén, chạy mã độc hay tạo kết nối C2 chưa, và liệu instance này đã bị hủy trong lệnh `TerminateInstances` lúc `14:19:48Z` hay vẫn đang hoạt động.
3. **Nội dung thay đổi `+19.416` bytes:** Chưa kiểm tra được nội dung tệp bị ghi đè và nội dung `OPEN_BUCKET_PLEASE_FIX.txt`.
4. **Tồn dư trên bucket:** Chưa có bằng chứng log xác nhận `OPEN_BUCKET_PLEASE_FIX.txt` đã bị xóa khỏi `frothlywebcode`.

---

## 3. Lý do xếp mức ưu tiên High (P2)

- Dù quyền công khai đã bị gỡ sau 56 phút và bản kích thước gốc đã được upload lại, **bằng chứng cho thấy mã nguồn triển khai đã bị bên ngoài ghi đè và đã được ít nhất một máy chủ EC2 nội bộ (`i-0cc93bade2b3cba63`) tải về**.
- Tài khoản thực hiện thay đổi không bật MFA (`mfaAuthenticated: false`) và có quyền cao trên cả S3, EC2 và IAM.
- Do chưa loại trừ được khả năng mã độc đã thực thi hoặc tồn lưu trên EC2, sự cố vượt quá phạm vi đóng nhanh tại L1 và cần L2/DFIR kiểm chứng.

---

## 4. Đề xuất đội kiểm tra tiếp (Next Actions — Đề xuất, chưa thực thi)

| Đội phụ trách | Hành động kiểm tra đề xuất |
|---|---|
| **SOC L2 / DFIR** | Kiểm tra `instanceId` trong sự kiện CloudTrail `TerminateInstances` (`a631e5de-4032-4ba4-9e57-a4bb7958ec9d` lúc `14:19:48Z`) để xác định `i-0cc93bade2b3cba63` đã bị terminate hay chưa; kiểm tra host logs, process/web logs và VPC Flow/network logs của `54.183.247.244` từ `13:33:35Z` trở đi; bảo toàn log và phân tích phần chênh `+19.416` bytes nếu thu hồi được bản lưu. |
| **Cloud / DevOps Owner (`bstoll`)** | Đối chiếu lịch thay đổi để xác nhận mục đích mở ACL lúc `13:01:46Z`; xác nhận hai IP nguồn `107.77.212.175` và `157.97.121.132`; kiểm tra tính toàn vẹn của bản `frothly_html_memcached.tar.gz` đang phục vụ và xóa `OPEN_BUCKET_PLEASE_FIX.txt` nếu còn trên bucket. |
| **IAM / Cloud Security** | Đánh giá bật bắt buộc MFA cho `bstoll`, bật S3 Block Public Access cho `frothlywebcode` (và cấp tài khoản), đồng thời kiểm tra thêm thay đổi `UpdateAccessKey` trên `web_admin` lúc `09:36:12Z`. |

---

## 5. Bằng chứng và Tài liệu đính kèm

- Báo cáo đầy đủ: [`report/incident-report.md`](incident-report.md)
- Dòng thời gian chuẩn UTC: [`timeline.csv`](../timeline.csv)
- Truy vấn tái lập & phát hiện: [`queries/01-data-inventory.spl`](../queries/01-data-inventory.spl) → [`queries/08-detection-s3-permission-change.spl`](../queries/08-detection-s3-permission-change.spl)
- Hồ sơ kiểm thử truy vấn phát hiện: [`tests/test-cases.md`](../tests/test-cases.md)
- Dữ liệu gốc xuất từ Splunk: thư mục [`evidence/`](../evidence/)

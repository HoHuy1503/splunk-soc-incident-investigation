# Triage Ticket (Nháp) — Thay đổi ACL công khai trên AWS S3 Bucket `frothlywebcode`

- **Trạng thái:** Đang điều tra (L1 Triage — Buổi 3)
- **Mức ưu tiên đề xuất:** **High (P2)**
- **Phạm vi tài nguyên:** AWS Account `622676721278`, Region `us-west-1`, S3 Bucket `frothlywebcode`
- **Cửa sổ thời gian (UTC):** `2018-08-20T12:15:00Z` – `2018-08-20T14:30:00Z`
- **Nguồn dữ liệu:** `index=botsv3` (`aws:cloudtrail`, `aws:s3:accesslogs`) — bộ dữ liệu mô phỏng Splunk BOTS v3

---

## 1. Xác minh sự kiện ban đầu (Initial Event Verification)

| Hạng mục | Sự kiện #1 (Mở quyền công khai) | Sự kiện #2 (Thu hồi quyền công khai) |
|---|---|---|
| **Thời gian (UTC)** | `2018-08-20T13:01:46Z` | `2018-08-20T13:57:54Z` |
| **Danh tính (Actor)** | `arn:aws:iam::622676721278:user/bstoll` (`IAMUser`) | `arn:aws:iam::622676721278:user/bstoll` (`IAMUser`) |
| **Principal ID** | `AIDAJUFKXZ44LV4EN4MGK` | `AIDAJUFKXZ44LV4EN4MGK` |
| **MFA / Phiên tạo lúc** | `mfaAuthenticated: false` (`12:19:44Z`) | `mfaAuthenticated: false` (`13:57:22Z`) |
| **Access Key ID (tạm)** | `ASIAZB6TMXZ7OA2RDK5X` | `ASIAZB6TMXZ7FWTIS4NJ` |
| **Source IP / Công cụ** | `107.77.212.175` / `signin.amazonaws.com` (S3 Console) | `107.77.212.175` / `signin.amazonaws.com` (S3 Console) |
| **Hành động & Tài nguyên** | `PutBucketAcl` trên `frothlywebcode` | `PutBucketAcl` trên `frothlywebcode` |
| **Nội dung thay đổi ACL** | Thêm nhóm `AllUsers` với quyền **`READ`** và **`WRITE`** (giữ `bstoll` `FULL_CONTROL` và `LogDelivery`) | **Gỡ bỏ** toàn bộ grant của `AllUsers` (chỉ còn `bstoll` và `LogDelivery`) |
| **Kết quả thực thi** | **Thành công** (`errorCode` rỗng; `responseElements: null`; đối chiếu S3 access log `REST.PUT.ACL` trả **HTTP 200**) | **Thành công** (`errorCode` rỗng; `responseElements: null`; đối chiếu S3 access log `REST.PUT.ACL` trả **HTTP 200**) |
| **Request ID đối chiếu** | `487488D003569438` (khớp cả CloudTrail & S3 access logs) | `6A18BDBBC85C6E81` (khớp cả CloudTrail & S3 access logs) |
| **Bằng chứng gốc** | `evidence/1797316401_34.csv` (dòng 2), `evidence/1797316669_35.csv` (dòng 50) | `evidence/1797316401_34.csv` (dòng 3), `evidence/1797316669_35.csv` (dòng 101) |

- **Truy vấn tái lập:** `queries/05-triage-putbucketacl.spl` (bổ sung chi tiết trích xuất ACL từ `queries/03-putbucketacl-detail.spl`).
- **Kết quả xuất đã xác minh:** `evidence/1797316401_34.csv` (`_raw` JSON) và `evidence/1797521793_5.csv` (bảng triage chuẩn hóa các trường `has_allusers`, `acl_grantee_uri`, `acl_permissions`, `mfaAuthenticated`, `requestID`).

---

## 2. So sánh với thay đổi tương tự trong dữ liệu

- Kết quả thống kê toàn bộ hành động `s3.amazonaws.com` trong `aws:cloudtrail` (`queries/02-cloudtrail-s3-actions.spl`, bằng chứng `evidence/1797316239_32.csv`) cho thấy chỉ có **duy nhất 2 sự kiện thay đổi quyền S3** trong toàn bộ dataset — chính là 2 sự kiện `PutBucketAcl` nêu trên của `bstoll` trên `frothlywebcode` (không có `PutBucketPolicy`, `PutObjectAcl` hay `PutBucketAcl` trên bucket khác để làm baseline bổ sung).
- So sánh trực tiếp giữa hai lần thay đổi:
  - Cả hai đều xuất phát từ cùng một người dùng (`bstoll`), cùng IP (`107.77.212.175`), qua S3 Console, không bật MFA (`mfaAuthenticated: false`).
  - Lần #1 tạo trạng thái phơi bày nghiêm trọng (`AllUsers` có cả `READ` và `WRITE`); lần #2 diễn ra sau **56 phút 08 giây** và đưa ACL trở về trạng thái ban đầu (loại bỏ `AllUsers`).

---

## 3. Phân tích hai giả thuyết

### Giả thuyết A — Thay đổi quản trị hợp lệ (hoặc thao tác nhầm của quản trị viên)
- **Điểm ủng hộ:**
  - Thực hiện bởi chính chủ sở hữu bucket (`bstoll`) qua giao diện AWS S3 Console, cùng một IP nguồn (`107.77.212.175`).
  - Sau 56 phút, chính `bstoll` quay lại gỡ quyền `AllUsers`, tải `frothly_html_memcached.tar.gz` về kiểm tra (`13:59:21Z`–`14:07:04Z`) và upload lại bản có kích thước gốc `3.057.116` bytes (`14:19:19Z`).
  - *Lưu ý phương pháp:* Không coi việc "không thấy change ticket" là bằng chứng trái phép vì bộ dữ liệu BOTS v3 không chứa hệ thống quản lý thay đổi (ITSM/ticket).
- **Điểm yếu / Rủi ro:** Dù xuất phát từ thao tác quản trị nhầm hay có chủ ý, việc cấp `AllUsers` quyền `WRITE` đã dẫn đến **tác động thực tế** trong thời gian mở quyền.

### Giả thuyết B — Thay đổi cần điều tra sự cố bảo mật (tài khoản bị lạm dụng hoặc lỗi cấu hình đã bị khai thác)
- **Điểm ủng hộ:**
  - Phiên đăng nhập thực hiện thay đổi không dùng MFA (`mfaAuthenticated: false`).
  - Quyền `AllUsers` `READ` + `WRITE` cho phép bất kỳ ai trên Internet đọc và ghi đè mã nguồn web trong bucket `frothlywebcode`.
  - **Bằng chứng bị truy cập và sửa đổi thực tế trong cửa sổ 56 phút (`evidence/1797317409_38.csv`):**
    1. `13:02:44Z`: IP `52.66.146.128` (không xác thực, requester `-`) tạo file `OPEN_BUCKET_PLEASE_FIX.txt` (HTTP 200).
    2. `13:03:46Z`: IP `35.182.246.222` (requester `-`) đọc `OPEN_BUCKET_PLEASE_FIX.txt` và tải `frothly_html_memcached.tar.gz` (`3.057.116` bytes, HTTP 200 — *lưu ý `_raw` lệch timestamp `01/Aug/2018`*).
    3. `13:04:17Z`: IP `35.182.246.222` (requester `-`) **ghi đè** `frothly_html_memcached.tar.gz` bằng tệp lớn hơn (`3.076.532` bytes, tăng `19.416` bytes, HTTP 200).
    4. `13:33:35Z`: Một EC2 instance nội bộ (`arn:aws:sts::622676721278:assumed-role/EC2InstanceRole/i-0cc93bade2b3cba63`, IP `54.183.247.244`) đã tải đúng bản bị ghi đè (`3.076.532` bytes, HTTP 200).

---

## 4. Đánh giá mức ưu tiên và lý do

- **Mức ưu tiên:** **High (P2)** — cần tiếp tục điều tra phạm vi sâu hơn (Buổi 4) và chuẩn bị chuyển giao L2.
- **Lý do:**
  1. Không chỉ là thay đổi cấu hình đáng ngờ mà **đã có bằng chứng rõ ràng object `frothly_html_memcached.tar.gz` bị bên ngoài không xác thực ghi đè** (thay đổi kích thước tệp).
  2. **Có dấu hiệu lan truyền sang hạ tầng nội bộ:** EC2 instance `i-0cc93bade2b3cba63` đã tải bản bị sửa đổi về trước khi `bstoll` kịp đóng quyền và khôi phục bản gốc.
  3. Dù `bstoll` đã thu hồi `AllUsers` lúc `13:57:54Z` và tải lại bản `3.057.116` bytes lúc `14:19:19Z`, rủi ro tồn dư trên EC2 instance `i-0cc93bade2b3cba63` vẫn chưa được kiểm chứng.

---

## 5. Câu hỏi chưa trả lời (Chuyển sang Buổi 4 & L2)

1. **Hành vi của `bstoll` trong CloudTrail:** Trước `13:01:46Z` và sau `13:57:54Z`, `bstoll` còn thực hiện hành động nào khác (đăng nhập `ConsoleLogin`, tạo/sửa IAM, EC2, S3 khác)? IP `107.77.212.175` có bất thường so với hoạt động khác của `bstoll` không?
2. **Tác động trên EC2 `i-0cc93bade2b3cba63`:** Instance này đã giải nén/triển khai bản `frothly_html_memcached.tar.gz` bị sửa đổi (`3.076.532` bytes) chưa? Có dấu hiệu thực thi mã lạ hoặc kết nối ra ngoài không?
3. **Nguồn bên ngoài:** Các IP `52.66.146.128`, `35.182.246.222` và `54.241.141.120` (bị chặn `403 AccessDenied` lúc `14:15:05Z`) còn truy cập bucket hoặc dịch vụ nào khác không?
4. **Trạng thái tệp còn sót:** Tệp `OPEN_BUCKET_PLEASE_FIX.txt` đã bị xóa khỏi bucket chưa, và nội dung thay đổi `19.416` bytes trong `frothly_html_memcached.tar.gz` là gì?

# Báo cáo Điều tra Sự cố: Thay đổi ACL Công khai trên AWS S3 Bucket `frothlywebcode`

- **Vai trò thực hiện:** SOC Analyst L1
- **Mức độ nghiêm trọng / Ưu tiên:** **High (P2)** — Đề xuất leo thang SOC L2
- **Môi trường & Dữ liệu:** Splunk Enterprise 10.4.0, bộ dữ liệu mô phỏng Splunk Boss of the SOC (BOTS) v3 (`index=botsv3`)
- **Tài nguyên trọng tâm:** AWS Account `622676721278` · Region `us-west-1` · S3 Bucket `frothlywebcode`
- **Cửa sổ điều tra (UTC):** `2018-08-20T12:15:00Z` – `2018-08-20T14:30:00Z` (kèm ngữ cảnh tài khoản `09:35:27Z` – `15:15:04Z`)

---

## 1. Tóm tắt điều hành (Executive Summary)

Lúc `2018-08-20T13:01:46Z`, người dùng IAM `bstoll` (`107.77.212.175`, phiên không xác thực MFA) đã thực hiện `PutBucketAcl` trên bucket S3 `frothlywebcode`, cấp quyền **`READ` và `WRITE` cho nhóm công khai `AllUsers`**. Quyền công khai này tồn tại trong **56 phút 08 giây** trước khi chính `bstoll` thu hồi lúc `13:57:54Z`.

Đối chiếu chéo giữa `aws:cloudtrail` và `aws:s3:accesslogs` xác nhận sự cố không chỉ dừng ở lỗi cấu hình: trong cửa sổ mở quyền, hai IP bên ngoài không xác thực đã tương tác trực tiếp với bucket — `52.66.146.128` tải lên tệp `OPEN_BUCKET_PLEASE_FIX.txt`, còn `35.182.246.222` tải về và **ghi đè** gói mã nguồn `frothly_html_memcached.tar.gz` (kích thước tăng từ `3.057.116` lên `3.076.532` bytes, tức `+19.416` bytes). Sau đó lúc `13:33:35Z`, một máy chủ EC2 nội bộ (`i-0cc93bade2b3cba63`) đã tải đúng bản bị sửa đổi này về. Dù `bstoll` đã đóng quyền công khai (`13:57:54Z`) và tải lại bản có kích thước gốc (`14:19:19Z`), tác động tiềm ẩn trên EC2 `i-0cc93bade2b3cba63` và nội dung sửa đổi vẫn chưa được xác minh, do đó cần bàn giao SOC L2 tiếp tục điều tra.

---

## 2. Điểm kích hoạt điều tra và Phạm vi

- **Điểm kích hoạt (Trigger):** Trong toàn bộ `6.571` sự kiện `aws:cloudtrail` (`queries/02-cloudtrail-s3-actions.spl`), chỉ có duy nhất **2 sự kiện thay đổi quyền S3**, đều là `PutBucketAcl` trên bucket `frothlywebcode` do `bstoll` thực hiện. Sự kiện đầu tiên (`13:01:46Z`) bổ sung grant `http://acs.amazonaws.com/groups/global/AllUsers` (`READ`, `WRITE`).
- **Nguồn log sử dụng:**
  - `aws:cloudtrail`: `6.571` sự kiện, bao phủ `2018-08-20T09:00:00Z` – `15:15:20Z` (chuẩn hóa từ múi giờ hiển thị Splunk UTC+7).
  - `aws:s3:accesslogs`: `1.274` sự kiện, bao phủ `2018-08-20T09:45:30Z` – `14:47:54Z` (`158` sự kiện thuộc `frothlywebcode`).
- **Phạm vi mở rộng (Scoping):**
  - Toàn bộ hoạt động của 3 IP ngoài (`52.66.146.128`, `35.182.246.222`, `54.241.141.120`) chỉ xuất hiện trên `frothlywebcode` trong S3 access logs (`14` dòng, `evidence/1797522416_8.csv`), không có dấu vết trên bucket khác hoặc CloudTrail.
  - Tài khoản `bstoll` có `615` sự kiện CloudTrail (`evidence/1797522391_7.csv`), chủ yếu từ IP `107.77.212.175`; trước đó lúc `09:35:27Z` có một phiên đăng nhập từ IP khác (`157.97.121.132`) thực hiện `UpdateAccessKey` trên user `web_admin`.

---

## 3. Phát hiện theo bằng chứng (Evidence-Based Findings)

Chi tiết toàn bộ 26 mốc chuẩn UTC và mã bằng chứng được lưu tại [`timeline.csv`](../timeline.csv). Kết luận được tách thành ba lớp độc lập:

### 3.1. Yêu cầu thay đổi quyền đã xảy ra (Xác nhận trực tiếp)
- `13:01:46Z`: `arn:aws:iam::622676721278:user/bstoll` (`AIDAJUFKXZ44LV4EN4MGK`, IP `107.77.212.175`, `mfaAuthenticated: false`) gọi `PutBucketAcl` thêm `AllUsers` (`READ`, `WRITE`) trên `frothlywebcode` (`requestID: 487488D003569438`, `evidence/1797521793_5.csv:2`).
- `13:57:54Z`: Cùng danh tính và IP gọi `PutBucketAcl` gỡ bỏ toàn bộ grant `AllUsers` (`requestID: 6A18BDBBC85C6E81`, `evidence/1797521793_5.csv:3`).

### 3.2. Quyền truy cập thực tế đã thay đổi (Xác nhận trực tiếp qua 3 lớp đối chiếu)
1. **Khớp `requestID` 1-1 giữa 2 nguồn log:** S3 access logs ghi nhận `REST.PUT.ACL` trả **HTTP 200** với cùng `requestID` `487488D003569438` (`13:01:46Z`) và `6A18BDBBC85C6E81` (`13:57:54Z`) (`evidence/1797316669_35.csv:50,101`).
2. **Thay đổi kích thước ACL trả về:** Phản hồi `REST.GET.ACL` (từ cả `bstoll` và `AWSConfig-Describe`) tăng từ `1380` bytes (trước `13:01:46Z`) lên `1765` bytes (trong cửa sổ mở quyền), rồi trở lại `1380` bytes (sau `13:57:54Z`).
3. **Hiệu lực sau khi đóng quyền:** Yêu cầu `REST.PUT.OBJECT` không xác thực từ IP `54.241.141.120` lúc `14:15:05Z` bị từ chối với **HTTP 403 `AccessDenied`** (`reqID: C802A0F1B2B4F034`).

### 3.3. Truy cập và sửa đổi tài nguyên được quan sát
| Thời gian (UTC) | Chủ thể (Actor / IP) | Hành động & Đối tượng | Kết quả | Mức tin cậy |
|---|---|---|---|---|
| `12:50:02Z` – `12:50:04Z` | Không xác thực (`52.66.146.128`) | Dò `REST.GET.ACL`, `REST.GET.BUCKET` trước khi mở ACL | `301 PermanentRedirect` | Trực tiếp |
| `13:02:44Z` | Không xác thực (`52.66.146.128`) | `REST.PUT.OBJECT` tạo `OPEN_BUCKET_PLEASE_FIX.txt` | **HTTP 200** (`377` bytes) | Trực tiếp |
| `13:03:45Z` – `13:03:46Z` | Không xác thực (`35.182.246.222`) | Liệt kê bucket, đọc `OPEN_BUCKET_PLEASE_FIX.txt` và tải `frothly_html_memcached.tar.gz` | **HTTP 200** (`3.057.116` bytes) | Trực tiếp / Tương quan* |
| `13:04:17Z` | Không xác thực (`35.182.246.222`) | `REST.PUT.OBJECT` **ghi đè** `frothly_html_memcached.tar.gz` | **HTTP 200** (`3.076.532` bytes, `+19.416` B) | Trực tiếp |
| `13:30:24Z` | `bstoll` (`107.77.212.175`) | CloudTrail `TerminateInstances` (`ec2:us-west-1`) | `Success` | Tương quan |
| `13:33:35Z` | `EC2InstanceRole/i-0cc93bade2b3cba63` (`54.183.247.244`) | `REST.GET.OBJECT` tải **bản bị ghi đè** `frothly_html_memcached.tar.gz` | **HTTP 200** (`3.076.532` bytes) | Trực tiếp |
| `13:59:21Z` – `14:07:04Z` | `bstoll` (`107.77.212.175`) | Tải bản bị sửa đổi (`3.076.532` bytes) 4 lần qua S3 Console | **HTTP 200** | Trực tiếp |
| `14:19:19Z` | `bstoll` (`107.77.212.175`) | `REST.PUT.OBJECT` khôi phục `frothly_html_memcached.tar.gz` kích thước gốc | **HTTP 200** (`3.057.116` bytes) | Trực tiếp |
| `14:19:48Z` → `14:23:32Z` / `14:25:32Z` | `bstoll` → EC2 `i-06fea586f3d3c8ce8`, `i-09cbc261e84259b54` | `TerminateInstances` → 2 EC2 mới tải bản kích thước gốc `3.057.116` bytes | `Success` / **HTTP 200** | Tương quan / Trực tiếp |

*\*Ghi chú: Sự kiện tải `frothly_html_memcached.tar.gz` lúc `13:03:46Z` (`reqID: E73F4898116AFB6D`) có `_time` trong Splunk là `2018-08-20T13:03:46Z`, nhưng chuỗi thời gian trong `_raw` ghi `[01/Aug/2018:04:44:02 +0000]`.*

---

## 4. Truy vấn phát hiện và Kết quả kiểm thử

Để hỗ trợ SOC L1 phát hiện sớm các thay đổi quyền S3 trong tương lai mà không tự gán nhãn mọi thay đổi là sự cố, truy vấn [`queries/08-detection-s3-permission-change.spl`](../queries/08-detection-s3-permission-change.spl) đã được xây dựng và kiểm thử qua **6 test case** ([`tests/test-cases.md`](../tests/test-cases.md)):
- **Dữ liệu BOTS v3 thật (`evidence/1797568686_34.csv`):** Bắt đủ `2/2` sự kiện `PutBucketAcl`, lọc sạch toàn bộ `6.569` sự kiện CloudTrail không liên quan và `1.274` S3 access logs (**Đạt** TC-01, TC-02).
- **Log tổng hợp `makeresults` tách biệt (`tests/1797568756_35.csv`):** Lọc bỏ `GetBucketAcl`, phân biệt đúng `FAILED: AccessDenied`, gắn cờ thiếu trường (`MISSING_ACTOR`/`MISSING_BUCKET`) và phát hiện `PutBucketPolicy` có `"Principal":"*"` (**Đạt** TC-03 → TC-06).

---

## 5. Giới hạn điều tra (Limitations)

1. **Dữ liệu mô phỏng:** BOTS v3 là bộ dữ liệu lab; không có hệ thống quản lý thay đổi (ITSM/ticket) để xác minh `bstoll` mở ACL do thao tác nhầm hay do bị chiếm quyền.
2. **Thiếu dữ liệu ở mức tệp và máy chủ (Host/Payload Telemetry):** CloudTrail và S3 access logs không cho biết nội dung `OPEN_BUCKET_PLEASE_FIX.txt`, không cho biết phần chênh `+19.416` bytes trong `frothly_html_memcached.tar.gz` chứa mã gì, và không chứng minh được EC2 `i-0cc93bade2b3cba63` đã giải nén/thực thi gói này hay chưa.
3. **Quan hệ nhân quả EC2:** Hai lệnh `TerminateInstances` của `bstoll` (`13:30:24Z`, `14:19:48Z`) nằm sát thời điểm các EC2 instance tải tệp từ S3 nhưng chưa kiểm chứng `instanceId` cụ thể từ Auto Scaling/EC2 logs nên chỉ ghi nhận ở mức **tương quan**.
4. **Bất thường timestamp trong dataset:** Event `E73F4898116AFB6D` có sự chênh lệch giữa `_time` và timestamp trong `_raw`.

---

## 6. Đề xuất xử lý (Recommendations)

*Lưu ý: Các mục dưới đây là **đề xuất trong phạm vi phân tích lab**, không khẳng định đã thực thi trên môi trường thực.*

- **Ưu tiên ngay (Chuyển L2 & Chủ tài nguyên):**
  1. Kiểm tra trạng thái sống/chết và nhật ký hệ thống/mạng của EC2 `i-0cc93bade2b3cba63` (`54.183.247.244`) từ `13:33:35Z` trở đi; xác minh instance này có phải mục tiêu của `TerminateInstances` lúc `14:19:48Z` không.
  2. Đối chiếu với chủ tài khoản `bstoll` về lý do thay đổi ACL, tính hợp lệ của IP `107.77.212.175` (và `157.97.121.132` lúc `09:35:27Z`), và kiểm tra xem `OPEN_BUCKET_PLEASE_FIX.txt` đã được xóa khỏi `frothlywebcode` chưa.
  3. Bảo toàn toàn bộ log CloudTrail, S3 access logs và snapshot/bản lưu `frothly_html_memcached.tar.gz` (`3.076.532` bytes) nếu còn tồn tại để phân tích mã độc.
- **Cải thiện dài hạn (Hardening & Detection):**
  4. Bật **S3 Block Public Access** ở cấp tài khoản và bucket cho các bucket chứa mã nguồn/artifact nội bộ.
  5. Bắt buộc **MFA** đối với mọi IAM User có quyền quản trị S3/EC2/IAM (`bstoll` hiện đăng nhập với `mfaAuthenticated: false`).
  6. Bật **S3 Versioning** và kiểm tra toàn vẹn (checksum/signature) trước khi EC2 tải và triển khai artifact từ S3.
  7. Triển khai rà soát định kỳ bằng truy vấn [`queries/08-detection-s3-permission-change.spl`](../queries/08-detection-s3-permission-change.spl).

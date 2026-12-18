# Splunk Incident Investigation — AWS S3 Public ACL Exposure (BOTS v3)

Dự án mô phỏng quy trình điều tra sự cố của **SOC Analyst L1** trên **Splunk Enterprise**: xác minh thay đổi quyền truy cập bất thường trên AWS S3, đối chiếu chéo giữa `aws:cloudtrail` và `aws:s3:accesslogs`, dựng timeline chuẩn UTC, viết & kiểm thử truy vấn phát hiện SPL, và lập báo cáo kèm ticket bàn giao SOC L2.

> **Lưu ý dữ liệu:** Toàn bộ phân tích thực hiện trên bộ dữ liệu mô phỏng công khai [Splunk Boss of the SOC (BOTS) v3](https://github.com/splunk/botsv3) — không đại diện cho sự cố AWS thực tế. Gói `botsv3_data_set.tgz` không được đẩy lên repo (đã chặn qua `.gitignore`).

---

## Tóm tắt kết quả điều tra

- **Tài nguyên trọng tâm:** AWS Account `622676721278` · Region `us-west-1` · S3 Bucket `frothlywebcode`
- **Sự kiện kích hoạt:** Lúc `2018-08-20T13:01:46Z`, IAM user `bstoll` (IP `107.77.212.175`, `mfaAuthenticated: false`) gọi `PutBucketAcl` cấp quyền **`AllUsers` `READ` + `WRITE`** trên `frothlywebcode` (duy trì **56 phút 08 giây** cho đến khi thu hồi lúc `13:57:54Z`).
- **Xác nhận quyền thực tế đổi:** Khớp 1-1 `requestID` (`487488D003569438`, `6A18BDBBC85C6E81`) với S3 access log `REST.PUT.ACL` trả **HTTP 200**; kích thước ACL phản hồi tăng `1380` → `1765` → `1380` bytes; yêu cầu `PUT` không xác thực lúc `14:15:05Z` bị chặn **HTTP 403 `AccessDenied`**.
- **Tác động quan sát được trong cửa sổ mở quyền:**
  - `13:02:44Z`: IP `52.66.146.128` (không xác thực) tạo tệp `OPEN_BUCKET_PLEASE_FIX.txt` (HTTP 200).
  - `13:03:46Z` → `13:04:17Z`: IP `35.182.246.222` (không xác thực) tải về và **ghi đè** `frothly_html_memcached.tar.gz` (`3.057.116` → `3.076.532` bytes, `+19.416` bytes, HTTP 200).
  - `13:33:35Z`: EC2 nội bộ `i-0cc93bade2b3cba63` (`EC2InstanceRole`, `54.183.247.244`) tải đúng bản bị sửa đổi (`3.076.532` bytes, HTTP 200).
  - `14:19:19Z` → `14:25:32Z`: `bstoll` upload lại bản kích thước gốc (`3.057.116` bytes) và 2 EC2 instance mới tải lại bản này.
- **Quyết định L1:** Leo thang **SOC L2 — Mức ưu tiên High (P2)** do chưa loại trừ được việc bản bị sửa đổi đã thực thi trên EC2 `i-0cc93bade2b3cba63` và chưa xác minh ý định/tính hợp lệ của `bstoll`.
- **Phát hiện & Kiểm thử:** Truy vấn [`queries/08-detection-s3-permission-change.spl`](queries/08-detection-s3-permission-change.spl) đạt **6/6 test case** trên dữ liệu BOTS v3 thật và tập kiểm thử tổng hợp tách biệt (`tests/test-cases.md`).

---

## Cấu trúc thư mục

```text
.
├── README.md                              # Tổng quan, kết quả và hướng dẫn chạy lại
├── timeline.csv                           # 26 mốc chuẩn UTC có evidence_id và confidence
├── docs/
│   ├── environment.md                     # Môi trường Splunk 10.4.0 & xác nhận index botsv3
│   ├── data-inventory.md                  # Kiểm kê nguồn log, độ bao phủ, trường thực tế
│   └── demo-and-cv.md                     # Kịch bản demo 2–3 phút và bullet CV
├── queries/                               # Chuỗi truy vấn SPL theo đúng trình tự điều tra
│   ├── 01-data-inventory.spl              # Thống kê 2 sourcetype và khung thời gian
│   ├── 02-cloudtrail-s3-actions.spl       # Thống kê eventName của S3 trong CloudTrail
│   ├── 03-putbucketacl-detail.spl         # Chi tiết sơ bộ các sự kiện PutBucketAcl
│   ├── 04-s3-object-access.spl            # Lọc GET/PUT object trên frothlywebcode
│   ├── 05-triage-putbucketacl.spl         # Triage PutBucketAcl (trích xuất ACL & MFA)
│   ├── 06-actor-cloudtrail-activity.spl   # Tra ngược toàn bộ hoạt động CloudTrail của bstoll
│   ├── 07-external-ip-pivot.spl           # Mở rộng phạm vi theo 3 IP bên ngoài
│   ├── 08-detection-s3-permission-change.spl # Truy vấn phát hiện thay đổi quyền S3 cho L1
│   └── 09-detection-synthetic-tests.spl   # Kiểm thử tình huống biên bằng makeresults
├── evidence/                              # Kết quả CSV xuất từ Splunk trên index=botsv3
├── tests/
│   ├── test-cases.md                      # Hồ sơ kiểm thử 6 test case (Đạt/Không đạt)
│   └── 1797568756_35.csv                  # Kết quả đo thực tế của tập kiểm thử tổng hợp
└── report/
    ├── triage-ticket-draft.md             # Ticket triage nháp (Buổi 3)
    ├── incident-report.md                 # Báo cáo điều tra sự cố hoàn chỉnh (1–2 trang)
    └── l2-handoff.md                      # Ticket bàn giao SOC L2
```

---

## Hướng dẫn chạy lại (Reproducibility)

### 1. Chuẩn bị môi trường
- Cài đặt **Splunk Enterprise** (đã kiểm chứng trên `10.4.0`, Windows 11).
- Tải và nạp bộ dữ liệu đã lập chỉ mục **BOTS v3** theo hướng dẫn chính thức tại: https://github.com/splunk/botsv3#installation
- Đảm bảo chọn phạm vi thời gian **All time** (`earliest=0`) khi chạy các truy vấn trên `index=botsv3`.

### 2. Chạy chuỗi truy vấn theo thứ tự điều tra
1. **Kiểm kê log:** Chạy [`queries/01-data-inventory.spl`](queries/01-data-inventory.spl) và [`queries/02-cloudtrail-s3-actions.spl`](queries/02-cloudtrail-s3-actions.spl) để xác nhận `6.571` event `aws:cloudtrail`, `1.274` event `aws:s3:accesslogs` và 2 sự kiện `PutBucketAcl`.
2. **Triage sự kiện ban đầu:** Chạy [`queries/05-triage-putbucketacl.spl`](queries/05-triage-putbucketacl.spl) để xác minh `bstoll`, `mfaAuthenticated=false`, `has_allusers=YES/NO` và `requestID`.
3. **Đối chiếu truy cập & mở rộng phạm vi:** Chạy [`queries/04-s3-object-access.spl`](queries/04-s3-object-access.spl), [`queries/06-actor-cloudtrail-activity.spl`](queries/06-actor-cloudtrail-activity.spl) và [`queries/07-external-ip-pivot.spl`](queries/07-external-ip-pivot.spl) để kiểm chứng từng mốc trong [`timeline.csv`](timeline.csv).
4. **Phát hiện & Kiểm thử:** Chạy [`queries/08-detection-s3-permission-change.spl`](queries/08-detection-s3-permission-change.spl) trên `index=botsv3` (kỳ vọng đúng `2` kết quả) và [`queries/09-detection-synthetic-tests.spl`](queries/09-detection-synthetic-tests.spl) (kỳ vọng `3/4` kết quả tổng hợp) rồi đối chiếu với [`tests/test-cases.md`](tests/test-cases.md).

---

## Tài liệu chính

- **Báo cáo điều tra:** [`report/incident-report.md`](report/incident-report.md)
- **Ticket bàn giao L2:** [`report/l2-handoff.md`](report/l2-handoff.md)
- **Dòng thời gian UTC:** [`timeline.csv`](timeline.csv)
- **Kiểm thử phát hiện:** [`tests/test-cases.md`](tests/test-cases.md)
- **Kịch bản demo & CV:** [`docs/demo-and-cv.md`](docs/demo-and-cv.md)

# Kiểm thử truy vấn phát hiện (Buổi 5)

- **Truy vấn phát hiện chính:** `queries/08-detection-s3-permission-change.spl`
- **Truy vấn kiểm thử log tổng hợp (không trộn vào `index=botsv3`):** `queries/09-detection-synthetic-tests.spl`
- **Kết quả xuất đã đo trên Splunk Enterprise 10.4.0 (ngày 2026-12-18):**
  - Dữ liệu BOTS v3 thật: `evidence/1797568686_34.csv` (trả về đúng `2` dòng)
  - Dữ liệu tổng hợp (`makeresults`): `tests/1797568756_35.csv` (trả về đúng `3/4` dòng; `test_id=1` bị lọc bỏ)
- **Tổng kết:** **6/6 test case Đạt** trên tập mẫu kiểm thử (không suy rộng thành tỷ lệ phát hiện tổng quát trên môi trường production).

---

## Bảng kết quả kiểm thử

| Mã TC | Nguồn dữ liệu | Đầu vào (Input) | Kỳ vọng (Expected) | Kết quả thực tế (Actual) | Đạt / Không đạt |
|---|---|---|---|---|---|
| **TC-01** | BOTS v3 thật (`index=botsv3`) | Chạy `queries/08-detection-s3-permission-change.spl` trên toàn bộ `index=botsv3` (`All time`) — chứa 2 sự kiện `PutBucketAcl` của `bstoll` trên `frothlywebcode` | Cả 2 sự kiện phải xuất hiện: `13:01:46Z` có `public_grant=YES`, `outcome=SUCCESS`, `review_signal="High Priority Review - Public grant detected"`; `13:57:54Z` có `public_grant=NO`, `outcome=SUCCESS`, `review_signal="Standard Review - S3 permission modified"` | Xuất hiện đủ 2 sự kiện trong `evidence/1797568686_34.csv` (dòng 2–3): `487488D003569438` (`public_grant=YES`, `SUCCESS`, `High Priority Review - Public grant detected`) và `6A18BDBBC85C6E81` (`public_grant=NO`, `SUCCESS`, `Standard Review - S3 permission modified`) | **Đạt** |
| **TC-02** | BOTS v3 thật (`index=botsv3`) | Toàn bộ các sự kiện không liên quan trong `index=botsv3` (6.569 event CloudTrail khác — gồm 763 thao tác đọc S3 như `GetBucketAcl`, `GetBucketPolicy`, `GetBucketLocation`, `ListBuckets` + EC2/IAM — và 1.274 event S3 access logs) | Không có sự kiện không liên quan nào xuất hiện trong kết quả (tổng số dòng trả về đúng bằng `2`) | `evidence/1797568686_34.csv` chỉ có đúng `2` dòng kết quả; `0` sự kiện không liên quan xuất hiện | **Đạt** |
| **TC-03** | **Log tổng hợp (`makeresults`)** | `test_id=1` (`GetBucketAcl`, thao tác đọc không liên quan) trong `queries/09-detection-synthetic-tests.spl` | Bị lọc bỏ, không xuất hiện trong bảng kết quả | `test_id=1` không xuất hiện trong `tests/1797568756_35.csv` | **Đạt** |
| **TC-04** | **Log tổng hợp (`makeresults`)** | `test_id=2` (`PutBucketAcl` thất bại với `errorCode="AccessDenied"`, có chuỗi `AllUsers`) | Xuất hiện và được phân biệt rõ là thất bại: `outcome="FAILED: AccessDenied"`, `review_signal="Review - Failed permission change attempt"` | `tests/1797568756_35.csv` dòng 2 trả về `test_id=2`, `public_grant=YES`, `outcome="FAILED: AccessDenied"`, `review_signal="Review - Failed permission change attempt"` | **Đạt** |
| **TC-05** | **Log tổng hợp (`makeresults`)** | `test_id=3` (`PutBucketAcl` thiếu `userIdentity.arn`, `bucketName`, `sourceIPAddress`, `mfaAuthenticated`) | Xuất hiện và gắn cờ thiếu trường: `actor="MISSING_ACTOR"`, `bucket="MISSING_BUCKET"`, `source_ip="MISSING_IP"`, `review_signal="Review - Incomplete telemetry (missing key field)"` | `tests/1797568756_35.csv` dòng 3 trả về `test_id=3`, `actor="MISSING_ACTOR"`, `source_ip="MISSING_IP"`, `bucket="MISSING_BUCKET"`, `mfa="UNKNOWN"`, `review_signal="Review - Incomplete telemetry (missing key field)"` | **Đạt** |
| **TC-06** | **Log tổng hợp (`makeresults`)** | `test_id=4` (`PutBucketPolicy` thành công với `"Principal":"*"`) | Xuất hiện với `public_grant="YES"`, `outcome="SUCCESS"`, `review_signal="High Priority Review - Public grant detected"` | `tests/1797568756_35.csv` dòng 4 trả về `test_id=4`, `eventName="PutBucketPolicy"`, `public_grant=YES`, `outcome="SUCCESS"`, `review_signal="High Priority Review - Public grant detected"` | **Đạt** |

---

## Ghi chú về phân tách dữ liệu kiểm thử

- Các test case **TC-03 đến TC-06** sử dụng lệnh `| makeresults` chạy hoàn toàn trong bộ nhớ khi truy vấn, **không ghi dữ liệu vào `index=botsv3`** và **không trộn vào bằng chứng của ca BOTS v3**.
- Truy vấn phát hiện được thiết kế ở mức **tín hiệu cần xem xét (`review_signal`)** cho SOC L1 bắt đầu triage, không tự động gán nhãn mọi thay đổi quyền S3 là sự cố bảo mật.

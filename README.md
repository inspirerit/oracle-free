# Tự động tạo máy chủ Oracle Cloud Always Free (ARM `VM.Standard.A1.Flex`)

Job tự động chạy bằng **GitHub Actions + Python** giúp săn slot máy chủ Always Free ARM (`VM.Standard.A1.Flex`, **Ubuntu 24.04 LTS**) tại region **`ap-singapore-1`**, tích hợp:
- Tự động tìm **Availability Domain**, **image Ubuntu 24.04 aarch64 mới nhất**, và **Public Subnet**.
- Chống phát sinh chi phí (**Always Free Guard**): mặc định khóa `1..4 OCPU`, `1..24 GB RAM`, `50..200 GB boot volume` và kiểm tra tổng tài nguyên `VM.Standard.A1.Flex` đang chạy trước khi tạo.
- Thông báo qua **Telegram Bot** ngay khi tạo thành công (kèm lệnh `ssh ubuntu@<public_ip>`), khi test Dry Run, hoặc khi gặp lỗi nghiêm trọng / vượt quota.
- Tự động **tắt workflow** sau khi tạo xong (không chạy thừa) và thoát mã `0` khi hết slot (không spam email lỗi GitHub).
- **Bảo mật log công khai**: Tự động ẩn Public IP, Private IP, Instance/Subnet/Image OCID, tiền tố tenancy AD và Telegram `chat_id`/`thread_id` khỏi log & Step Summary của GitHub Actions — chi tiết đầy đủ chỉ được gửi riêng qua Telegram.

---

## 1. Lấy API Key trên Oracle Cloud Console (`ap-singapore-1`)

1. Đăng nhập [Oracle Cloud Console](https://cloud.oracle.com/?region=ap-singapore-1).
2. Bấm biểu tượng **Profile** (góc trên phải) → **My profile**.
3. Chọn **API keys** (menu trái) → **Add API key**.
4. Chọn **Generate API key pair** → bấm **Download private key** (lưu file `.pem` an toàn) → bấm **Add**.
5. Màn hình **Configuration file preview** sẽ hiển thị các giá trị cần lưu:
   - `user` → dùng cho secret `OCI_USER_OCID`
   - `tenancy` → dùng cho secret `OCI_TENANCY_OCID`
   - `fingerprint` → dùng cho secret `OCI_FINGERPRINT`
   - Nội dung file `.pem` đã tải → dùng cho secret `OCI_PRIVATE_KEY`

---

## 2. Đảm bảo đã có VCN + Public Subnet

Nếu tài khoản chưa từng tạo máy chủ nào:
1. Vào **Networking** → **Virtual Cloud Networks**.
2. Chọn đúng compartment (thường là root compartment).
3. Bấm **Actions** → **Start VCN Wizard** → chọn **Create VCN with Internet Connectivity** → bấm **Start VCN Wizard** → giữ mặc định và bấm **Create**.

Script sẽ tự động chọn **Public Subnet** (ưu tiên regional subnet) mà bạn không cần nhập OCID.

---

## 3. Tạo SSH Key để đăng nhập máy chủ

Trên Windows PowerShell:

```powershell
ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\oci_free" -C "oci-free"
Get-Content "$env:USERPROFILE\.ssh\oci_free.pub"
```

Copy toàn bộ dòng bắt đầu bằng `ssh-ed25519 ...` để điền vào secret `OCI_SSH_PUBLIC_KEY`.
(Không tải private key `oci_free` lên GitHub.)

---

## 4. Tạo Telegram Bot & lấy Chat ID

1. Nhắn cho [@BotFather](https://t.me/BotFather) trên Telegram → gửi `/newbot` → làm theo hướng dẫn để nhận **`TELEGRAM_BOT_TOKEN`**.
2. Mở chat với bot vừa tạo và bấm **Start** (hoặc gửi tin nhắn bất kỳ như `hi`).
3. Mở trình duyệt tới `https://api.telegram.org/bot<TOKEN>/getUpdates` (thay `<TOKEN>` bằng token của bạn) → tìm `"chat":{"id": 123456789}` để lấy **`TELEGRAM_CHAT_ID`**.

*(Nếu chưa muốn dùng Telegram, có thể để trống cả 2 secret này. Với nhóm Telegram dạng Forum có chia Topic, bạn có thể nhập `TELEGRAM_CHAT_ID` theo dạng `-100<GROUP_ID>/<TOPIC_ID>` hoặc `<GROUP_ID>/<TOPIC_ID>`, hoặc tách riêng `TELEGRAM_THREAD_ID`.)*

---

## 5. Đưa repo lên GitHub & cấu hình Secrets / Variables

1. Tạo một repository mới trên GitHub (khuyên dùng **Private** nếu không muốn chia sẻ lịch sử log, hoặc **Public** để không giới hạn phút Actions — tuyệt đối **không** commit file `.env`, `.pem`, `.key`).
2. Push thư mục `d:\AI\oracle` lên repo:

```powershell
git init
git add .
git commit -m "Add OCI Always Free ARM VM automation"
git branch -M main
git remote add origin https://github.com/<USERNAME>/<REPO>.git
git push -u origin main
```

3. Trên GitHub: vào **Settings** → **Secrets and variables** → **Actions**:

### Secrets (bắt buộc)
| Secret | Giá trị |
| :--- | :--- |
| `OCI_USER_OCID` | `ocid1.user.oc1..xxxx` |
| `OCI_TENANCY_OCID` | `ocid1.tenancy.oc1..xxxx` |
| `OCI_FINGERPRINT` | `aa:bb:cc:dd:...` |
| `OCI_PRIVATE_KEY` | Toàn bộ nội dung file `.pem` (hoặc bản base64) |
| `OCI_SSH_PUBLIC_KEY` | Nội dung file `.pub` (`ssh-ed25519 ...`) |

### Secrets (tùy chọn)
| Secret | Giá trị |
| :--- | :--- |
| `OCI_KEY_PASSPHRASE` | Mật khẩu nếu private key `.pem` có mã hóa |
| `TELEGRAM_BOT_TOKEN` | Token từ `@BotFather` |
| `TELEGRAM_CHAT_ID` | ID người nhận / group nhận thông báo |

### Repository Variables (tùy chọn — chỉnh cấu hình dễ dàng)
| Variable | Mặc định | Ghi chú |
| :--- | :--- | :--- |
| `OCI_REGION` | `ap-singapore-1` | Region tạo máy |
| `OCI_OCPUS` | `2` | Số OCPU Always Free (`1`–`4`) |
| `OCI_MEMORY_GB` | `12` | RAM GB Always Free (`1`–`24`) |
| `OCI_BOOT_VOLUME_GB` | `50` | Ổ đĩa boot GB (`50`–`200`) |
| `OCI_DISPLAY_NAME` | `ubuntu-arm-free` | Tên hiển thị VM |
| `OCI_OS_VERSION` | `24.04` | Phiên bản Ubuntu |
| `OCI_UBUNTU_MINIMAL` | `false` | `true` nếu muốn bản Minimal nhẹ hơn |
| `OCI_COMPARTMENT_ID` | *(trống)* | Mặc định dùng root tenancy |
| `OCI_SUBNET_ID` | *(trống)* | Tự tìm public subnet nếu để trống |
| `OCI_IMAGE_ID` | *(trống)* | Tự tìm image mới nhất nếu để trống |
| `OCI_AVAILABILITY_DOMAINS` | *(trống)* | Danh sách AD cách nhau dấu phẩy |
| `OCI_RETRY_INTERVAL_SECONDS` | `60` | Nghỉ giữa các lần thử (tối thiểu `15`) |
| `OCI_MAX_RUNTIME_SECONDS` | `180` (workflow) / `240` (local) | Thời gian chạy tối đa mỗi lần trigger (`0` = 1 lượt mỗi lần chạy) |
| `OCI_AUTO_DISABLE_ON_SUCCESS` | `true` | Tự tắt workflow khi tạo xong / đã tồn tại / hết quota |
| `TELEGRAM_NOTIFY_ERRORS` | `true` | Gửi Telegram khi gặp lỗi cấu hình / API |
| `TELEGRAM_NOTIFY_OUT_OF_CAPACITY` | `false` | `true` nếu muốn báo cả khi hết slot (sẽ nhiều tin nhắn) |
| `TELEGRAM_HEARTBEAT_INTERVAL_HOURS` | `2` (workflow) / `0` (local) | Báo định kỳ job vẫn đang chạy mỗi `N` tiếng (`1` = 1 tiếng/lần, `2` = 2 tiếng/lần, `0` = tắt) |

### Gợi ý cấu hình ARM Always Free
| Mức cấu hình | `OCI_OCPUS` | `OCI_MEMORY_GB` | Ghi chú |
| :--- | :---: | :---: | :--- |
| Dễ trúng slot nhất | `1` | `6` | Tạo 1 máy nhỏ trước, hoặc tạo tối đa 4 máy `1 OCPU / 6 GB` |
| **Mặc định (cân bằng)** | `2` | `12` | Dễ có slot hơn 4 OCPU mà vẫn dư sức chạy Docker/app |
| Tối đa Always Free | `4` | `24` | Hiếm slot hơn ở `ap-singapore-1`, nên kiên nhẫn |

---

## 6. Chạy thử bằng Dry Run trước khi săn slot thật

1. Vào tab **Actions** trên GitHub → chọn **OCI Create Free Tier VM**.
2. Bấm **Run workflow** → tích chọn **Dry run** → bấm **Run workflow**.
3. Kiểm tra:
   - Step log xanh, hiển thị đúng `Availability Domain`, `Image Ubuntu 24.04 aarch64`, `Public Subnet`, và số OCPU/RAM đang sử dụng.
   - Telegram nhận được tin nhắn **`[DRY RUN] Kiểm tra cấu hình OCI thành công`**.
   - Workflow **không** tự tắt và **không** tạo máy chủ trong chế độ Dry Run.

---

## 7. Lưu ý giới hạn GitHub Actions & chạy thử trên Windows

- **Repo Public (cấu hình mặc định hiện tại)**: Không giới hạn phút chạy GitHub Actions. Workflow `.github/workflows/oci-create-vm.yml` đặt mức nhanh nhất hợp lệ của GitHub Actions: `cron: "3,8,13,18,23,28,33,38,43,48,53,58 * * * *"`, `OCI_RETRY_INTERVAL_SECONDS=60`, `OCI_MAX_RUNTIME_SECONDS=180` (~3 lượt thử mỗi 5 phút, tự thoát ngay sau lượt cuối nên không tốn thời gian chờ thừa và giữ an toàn dưới ngưỡng rate limit OCI).
- **Repo Private**: GitHub tặng **2.000 phút/tháng** miễn phí. Nếu chuyển sang Private, nên sửa `cron: "*/30 * * * *"` và `OCI_MAX_RUNTIME_SECONDS=0` (1 lượt/lần chạy → tốn ~1.488 phút/tháng, dưới ngưỡng 2.000 phút).
- **Chạy local trên Windows (dùng `py`)**:
  ```powershell
  Copy-Item .env.example .env
  # Điền thông tin vào file .env
  py -m pip install -r requirements.txt
  py scripts/create_vm.py --dry-run
  ```
- **Chạy unit test**:
  ```powershell
  py -m unittest discover -s tests -v
  ```

---

## 8. Kích hoạt đúng giờ 24/7 bằng `cron-job.org` (khuyên dùng)

Nếu `schedule` gốc của GitHub bị trễ hoặc không tự chạy, bạn có thể dùng dịch vụ miễn phí **cron-job.org** gọi thẳng API `workflow_dispatch`:

1. Tạo **Fine-grained Personal Access Token** tại GitHub → **Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**:
   - **Repository access**: `Only select repositories` → chọn đúng repo của bạn.
   - **Repository permissions**: chỉ cấp **`Actions: Read and write`**.
2. Tạo cron job mới trên `cron-job.org`:
   - **URL**: `https://api.github.com/repos/<USERNAME>/<REPO>/actions/workflows/oci-create-vm.yml/dispatches`
   - **Execution schedule**: `Every 5 minutes`
   - **Request method**: `POST`
   - **Headers**:
     - `Accept`: `application/vnd.github+json`
     - `Authorization`: `Bearer <FINE_GRAINED_PAT>`
     - `Content-Type`: `application/json`
     - `X-GitHub-Api-Version`: `2022-11-28`
   - **Request body**: `{"ref":"main"}`
3. Bấm **TEST RUN** — nhận HTTP **`204 No Content`** và thấy một run mới xuất hiện ngay trong tab **Actions** là thành công. Khi VM được tạo xong, workflow tự tắt nên `cron-job.org` cũng sẽ nhận `HTTP 422` và tự tạm dừng sau vài lần lỗi liên tiếp.

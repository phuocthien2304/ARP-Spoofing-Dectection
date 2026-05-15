# ARP Spoofing Detection — Hướng dẫn cài đặt & sử dụng

## Yêu cầu hệ thống

| Thành phần | Yêu cầu |
|---|---|
| OS | Windows 10/11 (64-bit) |
| Python | 3.9 – 3.11 |
| VMware Workstation | 16+ |
| VM Kali Linux | Gắn vào VMnet1 (Host-only) |
| Npcap | Bắt buộc để sniff traffic |

---

## Bước 1 — Clone project

```bash
git clone https://github.com/<your-repo>/arp-spoofing-detection.git
cd "arp-spoofing-detection"
```

---

## Bước 2 — Cài Python dependencies

```powershell
pip install -r requirements.txt
```

Nếu chưa có `requirements.txt`, cài thủ công:

```powershell
pip install scapy scikit-learn joblib numpy pandas
```

---

## Bước 3 — Cài Npcap (bắt buộc cho Scapy trên Windows)

1. Tải tại: https://npcap.com/#download
2. Cài với tùy chọn **"Install Npcap in WinPcap API-compatible Mode"** ✅
3. Khởi động lại máy sau khi cài

---

## Bước 4 — Cấu hình VMware

1. Kali Linux VM → **Network Adapter → Host-only (VMnet1)**
2. Windows host tự động có interface `VMware Network Adapter VMnet1`
3. Kiểm tra IP:

```powershell
# Windows
ipconfig | findstr "VMnet1" -A 5
```

```bash
# Kali
ip addr show eth0
```

> **Lab mẫu:** Windows=192.168.1.200 | Kali=192.168.1.50 | Gateway=192.168.1.1

---

## Bước 5 — Train models

```powershell
cd models
python ..\src\train_models.py --csv ..\data\arp_features.csv
cd ..
```

Kết quả — các file được tạo trong `models\`:
```
models\
├── model_random_forest.pkl
├── model_isolation_forest.pkl
├── model_autoencoder.json
├── scaler.pkl
└── rule_config.json
```

Verify:
```powershell
python -c "import joblib; print(joblib.load('models/model_random_forest.pkl'))"
```

---

## Bước 6 — Chạy pipeline (Live mode)

```powershell
python src\pipeline_v2.py `
  --mode live `
  --iface "VMware Network Adapter VMnet1" `
  --models models `
  --log logs\live_log.jsonl `
  --step 5
```

---

## Bước 7 — Chạy pipeline (Replay mode — test với CSV)

```powershell
python src\pipeline_v2.py `
  --mode replay `
  --csv data\arp_dataset_raw.csv `
  --models models `
  --log logs\replay_log.jsonl
```

---

## Bước 8 — Tấn công từ Kali (để test)

Mở terminal Kali, chạy 2 lệnh sau:

```bash
# Bật IP forwarding
echo 1 | sudo tee /proc/sys/net/ipv4/ip_forward

# ARP Spoofing tấn công Windows
sudo arpspoof -i eth0 -t 192.168.1.200 192.168.1.1
```

> Pipeline trên Windows sẽ hiển thị `🚨 ARP SPOOFING DETECTED!`

---

## Cấu trúc thư mục

```
arp-spoofing-detection/
├── src/
│   ├── pipeline_v2.py          # Pipeline chính
│   ├── train_models.py         # Train 4 models
│   ├── feature_extractor.py    # Trích xuất 8 features
│   └── arp_ipmac_table.py      # Theo dõi IP-MAC table
├── models/
│   ├── model_random_forest.pkl
│   ├── model_isolation_forest.pkl
│   ├── model_autoencoder.json
│   └── rule_config.json
├── data/
│   ├── arp_dataset_raw.csv     # 10,616 gói raw
│   └── arp_features.csv        # 213 windows × 8 features
├── logs/                       # Output JSONL logs
└── requirements.txt
```

---

## 4 Models trong Ensemble

| Model | File | Mô tả |
|---|---|---|
| Rule-Based | `rule_config.json` | Kiểm tra 5 ngưỡng cứng |
| Random Forest | `model_random_forest.pkl` | Classifier có giám sát |
| Isolation Forest | `model_isolation_forest.pkl` | Phát hiện anomaly |
| Autoencoder | `model_autoencoder.json` | Neural network tái tạo |

> **Ngưỡng Ensemble:** ≥ 3/4 votes → **ATTACK**

---

## 8 Features được trích xuất (sliding window 10s)

| Feature | Ý nghĩa |
|---|---|
| F1 mac_change_count | Số lần MAC thay đổi |
| F2 arp_reply_rate | Tỉ lệ ARP Reply / tổng ARP |
| F3 unsolicited_reply_count | Số ARP Reply không có Request |
| F4 unique_mac_per_ip | Số MAC khác nhau cho 1 IP |
| F5 ip_mac_conflict_flag | Có xung đột IP-MAC không |
| F6 time_delta_std | Độ lệch chuẩn thời gian giữa gói |
| F7 gratuitous_arp_count | Số Gratuitous ARP |
| F8 packet_rate | Tốc độ gói/giây |

---

## Troubleshooting

**Lỗi: `invalid load key '\x0f'` khi load pkl**
```powershell
# Xóa file cũ và train lại từ thư mục models\
cd models
del *.pkl
python ..\src\train_models.py --csv ..\data\arp_features.csv
```

**Lỗi: Scapy không sniff được**
- Kiểm tra Npcap đã cài chưa
- Chạy PowerShell với quyền **Administrator**
- Kiểm tra tên interface đúng:
```powershell
python -c "from scapy.arch.windows import get_windows_if_list; [print(i['name']) for i in get_windows_if_list()]"
```

**Không thấy ARP traffic từ Kali**
- Kiểm tra Kali và Windows cùng VMnet1
- Ping thử: `ping 192.168.1.200` từ Kali
- Kiểm tra Windows Firewall không block VMnet1

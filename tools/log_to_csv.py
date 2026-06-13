"""
Chuyển pipeline log (JSONL) → CSV để retrain models.

Cách dùng:
    python tools/log_to_csv.py \
        --normal logs/real_data/normal_log.jsonl \
        --attack logs/real_data/attack_log.jsonl \
        --output data/arp_features_real.csv
"""

import argparse
import json
import os
import pandas as pd


FEATURE_MAP = {
    "F1": "F1_mac_change_count",
    "F2": "F2_arp_reply_rate",
    "F3": "F3_unsolicited_reply_count",
    "F4": "F4_unique_mac_per_ip",
    "F5": "F5_ip_mac_conflict_flag",
    "F6": "F6_time_delta_std",
    "F7": "F7_gratuitous_arp_count",
    "F8": "F8_packet_rate",
}


def read_log(filepath: str, label: int) -> list[dict]:
    rows = []
    skipped = 0
    with open(filepath, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                feat  = entry.get("features", {})
                if not feat:
                    skipped += 1
                    continue
                row = {csv_name: feat.get(short, 0.0)
                       for short, csv_name in FEATURE_MAP.items()}
                row["label"] = label
                rows.append(row)
            except Exception:
                skipped += 1
    print(f"  Đọc {len(rows)} windows, bỏ qua {skipped} dòng lỗi")
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--normal", required=True,
                        help="Log file traffic bình thường (label=0)")
    parser.add_argument("--attack", required=True,
                        help="Log file traffic tấn công (label=1)")
    parser.add_argument("--output", default="data/arp_features_real.csv",
                        help="File CSV đầu ra")
    args = parser.parse_args()

    print("\n[1/3] Đọc log NORMAL...")
    normal_rows = read_log(args.normal, label=0)

    print("[2/3] Đọc log ATTACK...")
    attack_rows = read_log(args.attack, label=1)

    all_rows = normal_rows + attack_rows
    df = pd.DataFrame(all_rows)

    print(f"\n[3/3] Tổng dataset: {len(df)} windows")
    print(f"      Normal : {len(normal_rows)}  ({len(normal_rows)/len(df)*100:.1f}%)")
    print(f"      Attack : {len(attack_rows)}  ({len(attack_rows)/len(df)*100:.1f}%)")

    print("\n--- Thống kê features (Normal) ---")
    print(df[df.label == 0].describe().loc[["mean","std","min","max"]].to_string())

    print("\n--- Thống kê features (Attack) ---")
    print(df[df.label == 1].describe().loc[["mean","std","min","max"]].to_string())

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    df.to_csv(args.output, index=False)
    print(f"\nDa luu: {args.output}")

    # Gợi ý ngưỡng Rule model dựa trên dữ liệu thật
    print("\n--- Gợi ý ngưỡng rule_config.json (dựa trên dữ liệu thật) ---")
    n = df[df.label == 0]
    a = df[df.label == 1]
    for short, name in FEATURE_MAP.items():
        if name == "F5_ip_mac_conflict_flag":
            continue
        n_p95 = n[name].quantile(0.95)
        a_p05 = a[name].quantile(0.05)
        threshold = round((n_p95 + a_p05) / 2, 3)
        print(f"  {short} ({name}): normal_p95={n_p95:.3f}  attack_p05={a_p05:.3f}  → ngưỡng gợi ý: {threshold}")


if __name__ == "__main__":
    main()

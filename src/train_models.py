"""
╔══════════════════════════════════════════════════════════════╗
║  PHẦN 5 — CÁC MÔ HÌNH PHÁT HIỆN AI                        ║
║  5.1 Rule-Based Baseline (ngưỡng động)                     ║
║  5.2 Isolation Forest (unsupervised)                       ║
║  5.3 Random Forest    (supervised)                         ║
║  5.4 Autoencoder      (deep learning - numpy thuần)        ║
║  5.5 Ensemble         (majority voting)                    ║
╚══════════════════════════════════════════════════════════════╝

Cách dùng:
    python train_models.py --csv arp_features.csv
"""

import argparse
import json
import os
import pickle
import warnings
warnings.filterwarnings("ignore")

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split, StratifiedKFold
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (precision_score, recall_score, f1_score,
                              confusion_matrix, roc_auc_score,
                              classification_report)
import joblib

# Màu terminal
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

FEATURE_COLS = [
    "F1_mac_change_count",
    "F2_arp_reply_rate",
    "F3_unsolicited_reply_count",
    "F4_unique_mac_per_ip",
    "F5_ip_mac_conflict_flag",
    "F6_time_delta_std",
    "F7_gratuitous_arp_count",
    "F8_packet_rate",
]


# ══════════════════════════════════════════════
# LOAD & CHUẨN BỊ DỮ LIỆU
# ══════════════════════════════════════════════
def load_and_prepare(csv_path: str):
    """
    Load arp_features.csv, chuẩn bị X, y, scaler.
    Xử lý mất cân bằng class bằng SMOTE thủ công (oversampling).
    """
    print(f"\n{CYAN}[DATA] Đang load: {csv_path}{RESET}")
    df = pd.read_csv(csv_path)

    # Chỉ lấy các cột feature và label
    X = df[FEATURE_COLS].values.astype(float)
    y = df["label"].values.astype(int)

    print(f"[DATA] Tổng windows : {len(df)}")
    print(f"[DATA] Normal (0)   : {(y==0).sum()}")
    print(f"[DATA] Attack (1)   : {(y==1).sum()}")
    print(f"[DATA] Tỷ lệ        : {(y==0).sum()/len(y)*100:.1f}% / "
          f"{(y==1).sum()/len(y)*100:.1f}%")

    # Train/test split — stratified để giữ tỷ lệ
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # StandardScaler — fit trên train, transform cả train lẫn test
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled  = scaler.transform(X_test)

    # Normal-only data (cho Isolation Forest + Autoencoder)
    X_train_normal = X_train_scaled[y_train == 0]

    print(f"\n[DATA] Train set    : {len(X_train)} samples")
    print(f"[DATA] Test set     : {len(X_test)} samples")
    print(f"[DATA] Train normal : {len(X_train_normal)} samples")

    # Oversampling attack class thủ công (SMOTE đơn giản)
    X_attack = X_train_scaled[y_train == 1]
    n_normal  = (y_train == 0).sum()
    n_attack  = (y_train == 1).sum()

    if n_attack < n_normal:
        # Lặp lại attack samples cho đến khi cân bằng
        repeat = (n_normal // n_attack) + 1
        X_attack_over = np.tile(X_attack, (repeat, 1))[:n_normal]
        y_attack_over = np.ones(n_normal, dtype=int)

        X_train_bal = np.vstack([X_train_scaled[y_train==0], X_attack_over])
        y_train_bal = np.hstack([np.zeros(n_normal, int), y_attack_over])

        # Shuffle
        idx = np.random.permutation(len(X_train_bal))
        X_train_bal = X_train_bal[idx]
        y_train_bal = y_train_bal[idx]
        print(f"[DATA] Balanced train: {len(X_train_bal)} "
              f"(50%/50% sau oversampling)")
    else:
        X_train_bal = X_train_scaled
        y_train_bal = y_train

    return (X_train_scaled, X_train_bal, X_train_normal,
            X_test_scaled, y_train, y_train_bal, y_test,
            scaler, X_train, X_test)


# ══════════════════════════════════════════════
# ĐÁNH GIÁ MODEL
# ══════════════════════════════════════════════
def evaluate(name: str, y_true, y_pred, y_prob=None) -> dict:
    """Tính toán và in đầy đủ metrics."""
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec  = recall_score(y_true, y_pred, zero_division=0)
    f1   = f1_score(y_true, y_pred, zero_division=0)
    cm   = confusion_matrix(y_true, y_pred)

    tn, fp, fn, tp = cm.ravel() if cm.shape == (2,2) else (0,0,0,0)
    far  = fp / max(fp + tn, 1)  # False Alarm Rate
    auc  = roc_auc_score(y_true, y_prob) if y_prob is not None else 0.0

    print(f"\n{BOLD}{'─'*55}")
    print(f"  📊 {name}")
    print(f"{'─'*55}{RESET}")
    print(f"  Precision : {prec:.4f}  ({tp} TP / {tp+fp} predicted positive)")
    print(f"  Recall    : {rec:.4f}  ({tp} TP / {tp+fn} actual positive)")
    print(f"  F1-Score  : {f1:.4f}")
    print(f"  FAR       : {far:.4f}  ({fp} FP / {fp+tn} actual negative)")
    print(f"  AUC-ROC   : {auc:.4f}")
    print(f"  Confusion Matrix:")
    print(f"    TN={tn}  FP={fp}")
    print(f"    FN={fn}  TP={tp}")

    return {
        "model"    : name,
        "precision": round(prec, 4),
        "recall"   : round(rec,  4),
        "f1"       : round(f1,   4),
        "far"      : round(far,  4),
        "auc"      : round(auc,  4),
        "tp": int(tp), "fp": int(fp),
        "tn": int(tn), "fn": int(fn),
    }


# ══════════════════════════════════════════════
# 5.1 RULE-BASED BASELINE
# ══════════════════════════════════════════════
def train_rule_based(X_test_raw, y_test,
                     X_train_raw, y_train, outdir: str = ".") -> dict:
    """
    Rule-Based với ngưỡng động:
        threshold = base × (1 + load_factor)
        load_factor = packet_rate / max_observed_rate
    """
    print(f"\n{CYAN}{'═'*55}")
    print(f"  5.1 RULE-BASED BASELINE")
    print(f"{'═'*55}{RESET}")

    # Tính max_observed_rate từ training set
    # F8 là packet_rate (index 7 trong FEATURE_COLS)
    max_rate = max(X_train_raw[:, 7].max(), 1.0)
    print(f"  Max observed rate (train): {max_rate:.2f} pkt/s")

    def predict_one(x_raw):
        """x_raw là vector feature CHƯA scale."""
        # Lấy từng feature theo index
        mac_change  = x_raw[0]  # F1
        reply_rate  = x_raw[1]  # F2
        unsolicited = x_raw[2]  # F3
        unique_mac  = x_raw[3]  # F4
        conflict    = x_raw[4]  # F5
        gratuitous  = x_raw[6]  # F7
        pkt_rate    = x_raw[7]  # F8

        # Ngưỡng động
        load_factor = pkt_rate / max_rate
        thresh_mac   = 3  * (1 + load_factor)
        thresh_unsol = 5  * (1 + load_factor)
        thresh_grat  = 2  * (1 + load_factor)

        triggered = 0
        # RULE_1: MAC thay đổi
        if mac_change > thresh_mac    : triggered += 1
        # RULE_2: Unsolicited reply
        if unsolicited > thresh_unsol : triggered += 1
        # RULE_3: Unique MAC ≥ 2
        if unique_mac >= 2            : triggered += 1
        # RULE_4: Gratuitous ARP
        if gratuitous > thresh_grat   : triggered += 1
        # RULE_5: Reply rate gần 1.0
        if reply_rate >= 0.95         : triggered += 1

        score = triggered / 5.0
        pred  = 1 if triggered >= 2 else 0
        return pred, score

    preds  = []
    scores = []
    for x in X_test_raw:
        p, s = predict_one(x)
        preds.append(p)
        scores.append(s)

    preds  = np.array(preds)
    scores = np.array(scores)

    result = evaluate("Rule-Based", y_test, preds, scores)

    # Lưu config
    rule_config = {
        "max_observed_rate": float(max_rate),
        "dynamic_scale": 1.0,
        "base_thresholds": {
            "mac_change": 3, "unsolicited": 5,
            "unique_mac": 2, "gratuitous": 2,
            "reply_rate": 0.95
        }
    }
    rule_path = os.path.join(outdir, "rule_config.json")
    with open(rule_path, "w") as f:
        json.dump(rule_config, f, indent=2)
    print(f"  → Lưu config: {rule_path}")
    return result


# ══════════════════════════════════════════════
# 5.2 ISOLATION FOREST
# ══════════════════════════════════════════════
def train_isolation_forest(X_train_normal, X_test_scaled,
                            y_test, outdir: str = ".") -> dict:
    """
    Unsupervised — train chỉ trên normal traffic.
    Score âm → anomaly (attack), Score dương → normal.
    contamination=0.05 nghĩa là kỳ vọng 5% outliers.
    """
    print(f"\n{CYAN}{'═'*55}")
    print(f"  5.2 ISOLATION FOREST (Unsupervised)")
    print(f"{'═'*55}{RESET}")
    print(f"  Train trên {len(X_train_normal)} normal samples...")

    iso = IsolationForest(
        n_estimators  = 200,
        contamination = 0.05,
        random_state  = 42,
        n_jobs        = -1
    )
    iso.fit(X_train_normal)

    # Predict: -1=anomaly(attack), 1=normal
    raw_pred = iso.predict(X_test_scaled)
    preds    = np.where(raw_pred == -1, 1, 0)  # Đổi -1→1, 1→0

    # Score: decision_function trả về khoảng cách tới boundary
    # Âm = anomaly, Dương = normal
    # Chuyển về xác suất 0-1 (attack probability)
    raw_scores = iso.decision_function(X_test_scaled)
    # Normalize: âm → cao → attack
    scores = 1 / (1 + np.exp(raw_scores * 5))  # Sigmoid đảo

    result = evaluate("Isolation Forest", y_test, preds, scores)

    # Lưu model
    iso_path = os.path.join(outdir, "model_isolation_forest.pkl")
    joblib.dump(iso, iso_path)
    print(f"  → Lưu model: {iso_path}")
    return result


# ══════════════════════════════════════════════
# 5.3 RANDOM FOREST
# ══════════════════════════════════════════════
def train_random_forest(X_train_bal, y_train_bal,
                         X_test_scaled, y_test, outdir: str = ".") -> dict:
    """
    Supervised — train với dataset có label (0/1).
    Dùng balanced dataset sau oversampling.
    """
    print(f"\n{CYAN}{'═'*55}")
    print(f"  5.3 RANDOM FOREST (Supervised)")
    print(f"{'═'*55}{RESET}")
    print(f"  Train trên {len(X_train_bal)} samples (balanced)...")

    rf = RandomForestClassifier(
        n_estimators  = 100,
        max_depth     = 10,
        class_weight  = "balanced",
        random_state  = 42,
        n_jobs        = -1
    )
    rf.fit(X_train_bal, y_train_bal)

    preds  = rf.predict(X_test_scaled)
    scores = rf.predict_proba(X_test_scaled)[:, 1]  # P(attack)

    result = evaluate("Random Forest", y_test, preds, scores)

    # Feature importance
    importances = rf.feature_importances_
    feat_imp = sorted(zip(FEATURE_COLS, importances),
                      key=lambda x: x[1], reverse=True)

    print(f"\n  Feature Importance (Random Forest):")
    print(f"  {'Feature':<35} {'Importance':>10}")
    print(f"  {'─'*45}")
    for fname, imp in feat_imp:
        bar = "█" * int(imp * 50)
        print(f"  {fname:<35} {imp:>8.4f}  {bar}")

    # Lưu model + feature importance
    rf_path  = os.path.join(outdir, "model_random_forest.pkl")
    fi_path  = os.path.join(outdir, "feature_importance.csv")
    joblib.dump(rf, rf_path)
    feat_imp_df = pd.DataFrame(feat_imp, columns=["feature", "importance"])
    feat_imp_df.to_csv(fi_path, index=False)
    print(f"\n  → Lưu model: {rf_path}")
    print(f"  → Lưu importance: {fi_path}")
    return result


# ══════════════════════════════════════════════
# 5.4 AUTOENCODER (thuần NumPy — không cần TF)
# ══════════════════════════════════════════════
class NumpyAutoencoder:
    """
    Autoencoder tự implement bằng NumPy thuần.
    Architecture: 8→16→8→4→8→16→8
    Train trên normal traffic only.
    Anomaly = reconstruction error > threshold.
    """

    def __init__(self, input_dim=8, hidden_dims=[16, 8, 4],
                 lr=0.01, epochs=500, batch_size=16):
        self.lr          = lr
        self.epochs      = epochs
        self.batch_size  = batch_size
        self.threshold   = None

        # Xây dựng kiến trúc: Encoder + Decoder
        # Encoder: 8 → 16 → 8 → 4
        # Decoder: 4 → 8 → 16 → 8
        dims = [input_dim] + hidden_dims + \
               list(reversed(hidden_dims[:-1])) + [input_dim]

        # Khởi tạo weights bằng Xavier initialization
        np.random.seed(42)
        self.weights = []
        self.biases  = []
        for i in range(len(dims) - 1):
            scale = np.sqrt(2.0 / (dims[i] + dims[i+1]))
            W = np.random.randn(dims[i], dims[i+1]) * scale
            b = np.zeros(dims[i+1])
            self.weights.append(W)
            self.biases.append(b)

        self.dims = dims
        print(f"  Architecture: {' → '.join(map(str, dims))}")

    def _relu(self, x):
        return np.maximum(0, x)

    def _relu_grad(self, x):
        return (x > 0).astype(float)

    def _forward(self, X):
        """Forward pass — lưu activations cho backprop."""
        activations = [X]
        current = X
        for i, (W, b) in enumerate(zip(self.weights, self.biases)):
            z = current @ W + b
            # Tất cả layers dùng ReLU trừ output (linear)
            if i < len(self.weights) - 1:
                a = self._relu(z)
            else:
                a = z  # Output layer: linear activation
            activations.append(a)
            current = a
        return activations

    def _backward(self, activations):
        """Backpropagation — tính gradient."""
        X_input    = activations[0]
        X_output   = activations[-1]
        batch_size = X_input.shape[0]

        # Loss = MSE reconstruction error
        delta = (X_output - X_input) * 2 / batch_size

        grad_W = []
        grad_b = []

        for i in reversed(range(len(self.weights))):
            dW = activations[i].T @ delta
            db = delta.sum(axis=0)
            grad_W.insert(0, dW)
            grad_b.insert(0, db)

            if i > 0:  # Không cần grad cho input layer
                delta = delta @ self.weights[i].T
                delta *= self._relu_grad(activations[i])

        return grad_W, grad_b

    def fit(self, X_normal, X_val=None, verbose=True):
        """Train autoencoder trên normal traffic."""
        n = len(X_normal)
        history = []

        for epoch in range(self.epochs):
            # Shuffle
            idx = np.random.permutation(n)
            X_shuffled = X_normal[idx]

            epoch_loss = 0.0
            n_batches  = 0

            # Mini-batch gradient descent
            for start in range(0, n, self.batch_size):
                batch = X_shuffled[start:start + self.batch_size]
                if len(batch) == 0:
                    continue

                # Forward
                activations = self._forward(batch)
                X_recon     = activations[-1]

                # Loss MSE
                loss = np.mean((X_recon - batch) ** 2)
                epoch_loss += loss
                n_batches  += 1

                # Backward
                grad_W, grad_b = self._backward(activations)

                # Update weights (SGD)
                for i in range(len(self.weights)):
                    self.weights[i] -= self.lr * grad_W[i]
                    self.biases[i]  -= self.lr * grad_b[i]

            avg_loss = epoch_loss / max(n_batches, 1)
            history.append(avg_loss)

            # In tiến độ mỗi 100 epoch
            if verbose and (epoch + 1) % 100 == 0:
                val_loss = ""
                if X_val is not None:
                    v_pred = self._forward(X_val)[-1]
                    v_loss = np.mean((v_pred - X_val) ** 2)
                    val_loss = f" | Val Loss: {v_loss:.6f}"
                print(f"  Epoch {epoch+1:>4}/{self.epochs} "
                      f"| Train Loss: {avg_loss:.6f}{val_loss}")

        return history

    def reconstruction_error(self, X) -> np.ndarray:
        """Tính reconstruction error cho từng sample."""
        X_recon = self._forward(X)[-1]
        # MSE per sample
        errors  = np.mean((X_recon - X) ** 2, axis=1)
        return errors

    def set_threshold(self, X_val_normal):
        """
        Tính threshold từ validation set (normal only):
            threshold = mean(error) + 2 × std(error)
        """
        errors = self.reconstruction_error(X_val_normal)
        self.threshold = float(errors.mean() + 2 * errors.std())
        print(f"  Threshold = mean({errors.mean():.6f}) "
              f"+ 2×std({errors.std():.6f}) = {self.threshold:.6f}")
        return self.threshold

    def predict(self, X):
        """Predict: error > threshold → attack (1)."""
        if self.threshold is None:
            raise ValueError("Chưa set threshold! Gọi set_threshold() trước.")
        errors = self.reconstruction_error(X)
        return (errors > self.threshold).astype(int), errors

    def save(self, path: str):
        """Lưu model ra file."""
        data = {
            "weights"   : [W.tolist() for W in self.weights],
            "biases"    : [b.tolist() for b in self.biases],
            "threshold" : self.threshold,
            "dims"      : self.dims,
            "lr"        : self.lr,
        }
        with open(path, "w") as f:
            json.dump(data, f)

    @classmethod
    def load(cls, path: str):
        """Load model từ file."""
        with open(path) as f:
            data = json.load(f)
        ae = cls.__new__(cls)
        ae.weights   = [np.array(W) for W in data["weights"]]
        ae.biases    = [np.array(b) for b in data["biases"]]
        ae.threshold = data["threshold"]
        ae.dims      = data["dims"]
        ae.lr        = data["lr"]
        ae.epochs    = 0
        ae.batch_size= 16
        return ae


def train_autoencoder(X_train_normal, X_test_scaled,
                       y_test, outdir: str = ".") -> dict:
    """Train Autoencoder và đánh giá."""
    print(f"\n{CYAN}{'═'*55}")
    print(f"  5.4 AUTOENCODER (Deep Learning - NumPy)")
    print(f"{'═'*55}{RESET}")
    print(f"  Train trên {len(X_train_normal)} normal samples...")

    # Split normal train thành train/val (80/20)
    n_val   = max(int(len(X_train_normal) * 0.2), 1)
    X_ae_val   = X_train_normal[:n_val]
    X_ae_train = X_train_normal[n_val:]

    print(f"  AE Train: {len(X_ae_train)} | AE Val: {len(X_ae_val)}")

    # Khởi tạo và train autoencoder
    ae = NumpyAutoencoder(
        input_dim   = 8,
        hidden_dims = [16, 8, 4],
        lr          = 0.005,
        epochs      = 300,
        batch_size  = 8
    )

    ae.fit(X_ae_train, X_ae_val, verbose=True)

    # Set threshold từ validation normal set
    print(f"\n  Tính threshold từ validation set:")
    ae.set_threshold(X_ae_val)

    # Predict trên test set
    preds, errors = ae.predict(X_test_scaled)

    # Normalize errors thành probability score
    scores = (errors - errors.min()) / (errors.max() - errors.min() + 1e-8)

    result = evaluate("Autoencoder", y_test, preds, scores)

    # Lưu model
    ae_path  = os.path.join(outdir, "model_autoencoder.json")
    err_path = os.path.join(outdir, "autoencoder_errors.csv")
    ae.save(ae_path)
    print(f"  → Lưu model: {ae_path}")

    # Lưu reconstruction errors
    err_df = pd.DataFrame({
        "error": errors,
        "label": y_test,
        "pred" : preds
    })
    err_df.to_csv(err_path, index=False)
    print(f"  → Lưu errors: {err_path}")
    return result


# ══════════════════════════════════════════════
# 5.5 ENSEMBLE
# ══════════════════════════════════════════════
def train_ensemble(X_test_raw, X_test_scaled, y_test,
                   rule_config, iso_model, rf_model,
                   ae_model) -> dict:
    """
    Ensemble: majority voting từ 3 models.
    ≥ 2/3 models đồng ý → ALERT.
    """
    print(f"\n{CYAN}{'═'*55}")
    print(f"  5.5 ENSEMBLE (Majority Voting)")
    print(f"{'═'*55}{RESET}")

    max_rate = rule_config["max_observed_rate"]
    base     = rule_config["base_thresholds"]

    ensemble_preds  = []
    ensemble_scores = []

    for i, (x_raw, x_scaled) in enumerate(zip(X_test_raw, X_test_scaled)):
        # ── Model 1: Rule-Based ──
        load_factor = x_raw[7] / max_rate
        triggered = 0
        if x_raw[0] > base["mac_change"]  * (1+load_factor): triggered+=1
        if x_raw[2] > base["unsolicited"] * (1+load_factor): triggered+=1
        if x_raw[3] >= 2                                    : triggered+=1
        if x_raw[6] > base["gratuitous"]  * (1+load_factor): triggered+=1
        if x_raw[1] >= base["reply_rate"]                   : triggered+=1
        rule_pred  = 1 if triggered >= 2 else 0
        rule_score = triggered / 5.0

        # ── Model 2: Isolation Forest ──
        x2d      = x_scaled.reshape(1, -1)
        raw_pred = iso_model.predict(x2d)[0]
        iso_pred = 1 if raw_pred == -1 else 0
        iso_raw  = iso_model.decision_function(x2d)[0]
        iso_score= float(1 / (1 + np.exp(iso_raw * 5)))

        # ── Model 3: Random Forest ──
        rf_pred  = rf_model.predict(x2d)[0]
        rf_score = rf_model.predict_proba(x2d)[0, 1]

        # ── Majority Voting ──
        votes = rule_pred + iso_pred + rf_pred
        final = 1 if votes >= 2 else 0

        # Score tổng hợp (trung bình có trọng số)
        # RF có trọng số cao hơn vì supervised
        avg_score = (rule_score * 0.25 +
                     iso_score  * 0.30 +
                     float(rf_score)  * 0.45)

        ensemble_preds.append(final)
        ensemble_scores.append(avg_score)

    ensemble_preds  = np.array(ensemble_preds)
    ensemble_scores = np.array(ensemble_scores)

    result = evaluate("Ensemble", y_test, ensemble_preds, ensemble_scores)
    return result


# ══════════════════════════════════════════════
# BẢNG TỔNG KẾT SO SÁNH
# ══════════════════════════════════════════════
def print_comparison_table(results: list, outdir: str = "."):
    """In bảng so sánh tất cả models."""
    print(f"\n{BOLD}{'═'*70}")
    print(f"  BẢNG SO SÁNH KẾT QUẢ — TẤT CẢ MODELS")
    print(f"{'═'*70}{RESET}")
    print(f"  {'Model':<20} {'Precision':>10} {'Recall':>8} "
          f"{'F1':>8} {'FAR':>8} {'AUC':>8}")
    print(f"  {'─'*20} {'─'*10} {'─'*8} {'─'*8} {'─'*8} {'─'*8}")

    best_f1 = max(r["f1"] for r in results)
    for r in results:
        marker = " ⭐" if r["f1"] == best_f1 else ""
        print(f"  {r['model']:<20} {r['precision']:>10.4f} "
              f"{r['recall']:>8.4f} {r['f1']:>8.4f} "
              f"{r['far']:>8.4f} {r['auc']:>8.4f}{marker}")

    print(f"{'═'*70}")

    # Lưu bảng ra CSV
    cmp_path = os.path.join(outdir, "model_comparison.csv")
    pd.DataFrame(results).to_csv(cmp_path, index=False)
    print(f"\n  → Lưu bảng: {cmp_path}")


# ══════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(
        description="Phần 5: Train tất cả model AI phát hiện ARP Spoofing"
    )
    parser.add_argument("--csv", type=str, default="data/arp_features.csv",
                        help="File CSV features từ Phần 3")
    parser.add_argument("--outdir", type=str, default="models",
                        help="Thư mục lưu models (mặc định: models/)")
    args = parser.parse_args()
    os.makedirs(args.outdir, exist_ok=True)

    print(f"\n{BOLD}{'═'*55}")
    print(f"  PHẦN 5 — TRAINING AI MODELS")
    print(f"{'═'*55}{RESET}")

    # ── Load data ──
    (X_train_scaled, X_train_bal, X_train_normal,
     X_test_scaled, y_train, y_train_bal, y_test,
     scaler, X_train_raw, X_test_raw) = load_and_prepare(args.csv)

    # Lưu scaler
    scaler_path = os.path.join(args.outdir, "scaler.pkl")
    joblib.dump(scaler, scaler_path)
    print(f"\n[INFO] Lưu scaler: {scaler_path}")

    results = []

    # ── 5.1 Rule-Based ──
    r1 = train_rule_based(X_test_raw, y_test, X_train_raw, y_train,
                          outdir=args.outdir)
    results.append(r1)

    # ── 5.2 Isolation Forest ──
    r2 = train_isolation_forest(X_train_normal, X_test_scaled, y_test,
                                outdir=args.outdir)
    results.append(r2)

    # Load lại model để dùng cho ensemble
    iso_model = joblib.load(os.path.join(args.outdir, "model_isolation_forest.pkl"))

    # ── 5.3 Random Forest ──
    r3 = train_random_forest(X_train_bal, y_train_bal,
                              X_test_scaled, y_test, outdir=args.outdir)
    results.append(r3)
    rf_model = joblib.load(os.path.join(args.outdir, "model_random_forest.pkl"))

    # ── 5.4 Autoencoder ──
    r4 = train_autoencoder(X_train_normal, X_test_scaled, y_test,
                           outdir=args.outdir)
    results.append(r4)
    ae_model = NumpyAutoencoder.load(
        os.path.join(args.outdir, "model_autoencoder.json"))

    # Load rule config cho ensemble
    with open(os.path.join(args.outdir, "rule_config.json")) as f:
        rule_config = json.load(f)

    # ── 5.5 Ensemble ──
    r5 = train_ensemble(X_test_raw, X_test_scaled, y_test,
                        rule_config, iso_model, rf_model, ae_model)
    results.append(r5)

    # ── Bảng tổng kết ──
    print_comparison_table(results, outdir=args.outdir)

    print(f"\n{GREEN}{BOLD}✅ PHẦN 5 HOÀN THÀNH!{RESET}")
    print(f"\nCác file đã tạo ra:")
    files = [
        "scaler.pkl",
        "rule_config.json",
        "model_isolation_forest.pkl",
        "model_random_forest.pkl",
        "feature_importance.csv",
        "model_autoencoder.json",
        "autoencoder_errors.csv",
        "model_comparison.csv",
    ]
    for f in files:
        p = os.path.join(args.outdir, f)
        exists = "✅" if os.path.exists(p) else "❌"
        print(f"  {exists} {p}")


if __name__ == "__main__":
    main()

import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import seaborn as sns
import os

os.makedirs("../plots", exist_ok=True)

try:
    df = pd.read_csv("../data/parsed_logs.csv")
    print(f"Loaded {len(df)} records.")
except FileNotFoundError:
    print("Error: Run parser_and_rules.py first.")
    exit()

sns.set_theme(style="darkgrid")
PALETTE = {"success": "#2ecc71", "failure": "#e74c3c"}

# ── 1. Login Distribution ──────────────────────────────────────────────────
fig, ax = plt.subplots(figsize=(7, 4))
counts = df["login_result"].value_counts()
bars = ax.bar(counts.index, counts.values, color=[PALETTE[k] for k in counts.index], edgecolor="white", width=0.5)
for bar in bars:
    ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.3, str(int(bar.get_height())), ha='center', fontweight='bold')
ax.set_title("Login Success vs Failure Distribution", fontsize=13, fontweight='bold')
ax.set_xlabel("Login Result"); ax.set_ylabel("Count")
plt.tight_layout()
plt.savefig("../plots/login_distribution.png", dpi=150)
plt.close()
print("Saved login_distribution.png")

# ── 2. Hourly Activity Heatmap ─────────────────────────────────────────────
fig, ax = plt.subplots(figsize=(12, 4))
hourly = df.groupby(["hour", "login_result"]).size().unstack(fill_value=0)
hourly.plot(kind="bar", stacked=True, color=[PALETTE["failure"], PALETTE["success"]], ax=ax, edgecolor="white")
ax.set_title("Hourly Login Activity (Success vs Failure)", fontsize=13, fontweight='bold')
ax.set_xlabel("Hour of Day"); ax.set_ylabel("Login Attempts")
ax.set_xticklabels(ax.get_xticklabels(), rotation=0)
ax.legend(["Failure", "Success"])
plt.tight_layout()
plt.savefig("../plots/hourly_activity.png", dpi=150)
plt.close()
print("Saved hourly_activity.png")

# ── 3. Anomaly Scatter ────────────────────────────────────────────────────
fig, ax = plt.subplots(figsize=(10, 5))
normal    = df[df["anomaly"] == 0]
anomalies = df[df["anomaly"] == 1]
ax.scatter(normal["hour"],    normal["role"],    c="#2ecc71", s=80,  alpha=0.6, label="Normal",   zorder=2)
ax.scatter(anomalies["hour"], anomalies["role"], c="#e74c3c", s=150, alpha=0.9, label="⚠ Anomaly", marker="X", zorder=3)
ax.axvspan(0, 6,  color="red",    alpha=0.07, label="High-Risk Hours (00–06)")
ax.axvspan(22,24, color="orange", alpha=0.07, label="Off-Hours (22–24)")
ax.set_title("Anomaly Detection: Suspicious Login Patterns", fontsize=13, fontweight='bold')
ax.set_xlabel("Hour of Day"); ax.set_ylabel("User Role")
ax.legend(fontsize=9); ax.grid(True, alpha=0.4)
plt.tight_layout()
plt.savefig("../plots/anomalies.png", dpi=150)
plt.close()
print("Saved anomalies.png")

# ── 4. Trust Score Distribution ───────────────────────────────────────────
fig, ax = plt.subplots(figsize=(9, 4))
colors = df["anomaly"].map({0: "#3498db", 1: "#e74c3c"})
ax.scatter(range(len(df)), df["trust_score"], c=colors, s=50, alpha=0.7)
ax.axhline(70, color="green",  linestyle="--", linewidth=1.5, label="ALLOW threshold (70)")
ax.axhline(40, color="orange", linestyle="--", linewidth=1.5, label="RESTRICT threshold (40)")
ax.fill_between(range(len(df)), 70, 100, alpha=0.05, color="green")
ax.fill_between(range(len(df)), 40, 70,  alpha=0.05, color="orange")
ax.fill_between(range(len(df)), 0,  40,  alpha=0.05, color="red")
normal_patch   = mpatches.Patch(color='#3498db', label='Normal')
anomaly_patch  = mpatches.Patch(color='#e74c3c', label='Anomaly')
ax.legend(handles=[normal_patch, anomaly_patch,
          mpatches.Patch(color='green', alpha=0.4, label='ALLOW zone'),
          mpatches.Patch(color='orange', alpha=0.4, label='RESTRICT zone'),
          mpatches.Patch(color='red', alpha=0.4, label='BLOCK zone')])
ax.set_title("Dynamic Trust Score per Login Attempt", fontsize=13, fontweight='bold')
ax.set_xlabel("Login Event Index"); ax.set_ylabel("Trust Score (0–100)")
plt.tight_layout()
plt.savefig("../plots/trust_scores.png", dpi=150)
plt.close()
print("Saved trust_scores.png")

# ── 5. Role-based Access Decision ─────────────────────────────────────────
fig, ax = plt.subplots(figsize=(8, 4))
role_decision = df.groupby(["role", "access_decision"]).size().unstack(fill_value=0)
role_decision.plot(kind="bar", color=["#e74c3c","#2ecc71"], ax=ax, edgecolor="white")
ax.set_title("Access Decisions by User Role", fontsize=13, fontweight='bold')
ax.set_xlabel("User Role"); ax.set_ylabel("Count")
ax.set_xticklabels(ax.get_xticklabels(), rotation=0)
plt.tight_layout()
plt.savefig("../plots/access_by_role.png", dpi=150)
plt.close()
print("Saved access_by_role.png")

# ── 6. Device Fingerprint Clustering ──────────────────────────────────────
from sklearn.preprocessing import LabelEncoder
from sklearn.cluster import KMeans

le = LabelEncoder()
df["os_e"]   = le.fit_transform(df["os"])
le2 = LabelEncoder()
df["role_e"] = le2.fit_transform(df["role"])

kmeans = KMeans(n_clusters=3, random_state=42, n_init=10)
df["cluster"] = kmeans.fit_predict(df[["os_e","role_e"]])

fig, ax = plt.subplots(figsize=(8, 5))
cluster_colors = {0:"#3498db", 1:"#e67e22", 2:"#9b59b6"}
for c in [0,1,2]:
    sub = df[df["cluster"]==c]
    ax.scatter(sub["os_e"], sub["role_e"], c=cluster_colors[c], s=80, alpha=0.7, label=f"Cluster {c}")
ax.set_title("Device Fingerprint Clustering (OS vs Role)", fontsize=13, fontweight='bold')
ax.set_xlabel("OS (Encoded)"); ax.set_ylabel("Role (Encoded)")
ax.legend(); ax.grid(True, alpha=0.4)
plt.tight_layout()
plt.savefig("../plots/device_clustering.png", dpi=150)
plt.close()
print("Saved device_clustering.png")

print("\n✅ All 6 plots generated in ../plots/")

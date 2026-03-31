import pandas as pd
import os

try:
    df = pd.read_csv("../data/auth_logs.csv")
    print(f"Loaded {len(df)} records from auth_logs.csv")
except FileNotFoundError:
    print("Error: auth_logs.csv not found! Run generate_data.py first.")
    exit()

# --- Extract Hour ---
df["hour"] = df["timestamp"].str[:2].astype(int)

# --- Known MAC whitelist (first 35 are registered devices) ---
known_macs = set([f"AA:BB:CC:DD:EE:{str(i).zfill(2)}" for i in range(1, 36)])

# --- Access Control Rules ---
def access_rule(role, hour, mac, os_type, login_result):
    if mac not in known_macs:
        return "BLOCK"
    if os_type == "Unknown":
        return "BLOCK"
    if role == "faculty":
        return "ALLOW"
    elif role == "student" and 7 <= hour <= 22:
        return "ALLOW" if login_result == "success" else "BLOCK"
    else:
        return "BLOCK"

df["access_decision"] = df.apply(
    lambda r: access_rule(r["role"], r["hour"], r["mac"], r["os"], r["login_result"]), axis=1
)

# --- Dynamic Trust Score Engine ---
# Trust = f(Device, Location/Time, Behavior)
# Score 0–100. Thresholds: >=70 ALLOW, 40–69 RESTRICT, <40 BLOCK

def compute_trust_score(role, hour, mac, os_type, login_result):
    score = 50  # baseline

    # Device factor (+/-)
    if mac in known_macs:
        score += 20
    else:
        score -= 30

    if os_type == "Unknown":
        score -= 20
    elif os_type in ["Windows", "MacOS", "Linux"]:
        score += 10

    # Role factor
    if role == "faculty":
        score += 15
    elif role == "student":
        score += 5
    else:
        score -= 10  # guest

    # Time factor
    if 8 <= hour <= 18:
        score += 10
    elif 6 <= hour <= 22:
        score += 0
    else:
        score -= 20  # off-hours

    # Behavior factor
    if login_result == "success":
        score += 10
    else:
        score -= 15

    return max(0, min(100, score))

df["trust_score"] = df.apply(
    lambda r: compute_trust_score(r["role"], r["hour"], r["mac"], r["os"], r["login_result"]), axis=1
)

# --- Anomaly Detection (multi-factor) ---
df["unknown_mac"] = (~df["mac"].isin(known_macs)).astype(int)

df["anomaly"] = (
    (df["login_result"] == "failure") &
    ((df["hour"] < 6) | (df["unknown_mac"] == 1) | (df["os"] == "Unknown"))
).astype(int)

print("\n--- Summary ---")
print(f"Total Records   : {len(df)}")
print(f"ALLOW decisions : {len(df[df['access_decision']=='ALLOW'])}")
print(f"BLOCK decisions : {len(df[df['access_decision']=='BLOCK'])}")
print(f"Anomalies Flagged: {df['anomaly'].sum()}")
print(f"Avg Trust Score : {df['trust_score'].mean():.1f}")

df.to_csv("../data/parsed_logs.csv", index=False)
print("\nSaved -> ../data/parsed_logs.csv")

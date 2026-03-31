import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.tree import DecisionTreeClassifier
from sklearn.svm import SVC
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import joblib
import os

try:
    df = pd.read_csv("../data/parsed_logs.csv")
    print(f"Loaded {len(df)} records.")
except FileNotFoundError:
    print("Error: Run parser_and_rules.py first.")
    exit()

# --- Encode Features ---
le_mac  = LabelEncoder()
le_os   = LabelEncoder()
le_role = LabelEncoder()
le_access = LabelEncoder()

df["mac_e"]    = le_mac.fit_transform(df["mac"])
df["os_e"]     = le_os.fit_transform(df["os"])
df["role_e"]   = le_role.fit_transform(df["role"])
df["access_e"] = le_access.fit_transform(df["access_decision"])

X = df[["mac_e", "os_e", "role_e", "hour", "trust_score"]]
y_access  = df["access_e"]
y_anomaly = df["anomaly"]

X_train, X_test, y_acc_train, y_acc_test = train_test_split(X, y_access,  test_size=0.25, random_state=42)
_,       _,      y_ano_train, y_ano_test  = train_test_split(X, y_anomaly, test_size=0.25, random_state=42)

# --- Decision Tree: Access Control ---
print("\n[1] Decision Tree — Access Control Classification")
dt = DecisionTreeClassifier(max_depth=5, random_state=42)
dt.fit(X_train, y_acc_train)
dt_preds = dt.predict(X_test)
dt_acc = accuracy_score(y_acc_test, dt_preds)
print(f"    Accuracy : {dt_acc*100:.2f}%")
print(f"    Report:\n{classification_report(y_acc_test, dt_preds, target_names=le_access.classes_)}")

# --- SVM: Intrusion Detection ---
print("\n[2] SVM — Intrusion / Anomaly Detection")
svm = SVC(kernel='rbf', C=1.0, gamma='scale', random_state=42, probability=True)
svm.fit(X_train, y_ano_train)
svm_preds = svm.predict(X_test)
svm_acc = accuracy_score(y_ano_test, svm_preds)
print(f"    Accuracy : {svm_acc*100:.2f}%")
print(f"    Report:\n{classification_report(y_ano_test, svm_preds, target_names=['Normal','Anomaly'])}")

# --- Comparison ---
print("\n" + "="*55)
print(f"  {'Model':<22} | {'Task':<22} | {'Accuracy':>8}")
print("="*55)
print(f"  {'Decision Tree':<22} | {'Access Control':<22} | {dt_acc:>8.2%}")
print(f"  {'SVM (RBF Kernel)':<22} | {'Intrusion Detection':<22} | {svm_acc:>8.2%}")
print("="*55)

# --- Save Everything ---
os.makedirs("../models", exist_ok=True)
joblib.dump(dt,       "../models/dt_model.pkl")
joblib.dump(svm,      "../models/svm_model.pkl")
joblib.dump(le_mac,   "../models/le_mac.pkl")
joblib.dump(le_os,    "../models/le_os.pkl")
joblib.dump(le_role,  "../models/le_role.pkl")
joblib.dump(le_access,"../models/le_access.pkl")

# Save accuracy metrics for dashboard
metrics = {"dt_accuracy": round(dt_acc*100,2), "svm_accuracy": round(svm_acc*100,2)}
import json
with open("../models/metrics.json","w") as f:
    json.dump(metrics, f)

print("\nAll models + encoders saved to ../models/")

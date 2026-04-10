import pandas as pd
import random
import os

random.seed(42)

mac_pool = [f"AA:BB:CC:DD:EE:{str(i).zfill(2)}" for i in range(1, 51)]
unknown_macs = [f"FF:FF:FF:FF:FF:{str(i).zfill(2)}" for i in range(1, 21)]

roles = ["faculty", "student", "guest"]
os_map = {
    "faculty": ["Windows", "MacOS", "Linux"],
    "student": ["Windows", "Android", "Linux"],
    "guest":   ["Unknown", "Android", "Windows"]
}

records = []

# Normal faculty logins — daytime, mostly success
for i in range(25):
    hour = random.randint(8, 20)
    records.append({
        "timestamp": f"{str(hour).zfill(2)}:{random.choice(['00','15','30','45'])}",
        "mac": random.choice(mac_pool[:15]),
        "os": random.choice(os_map["faculty"]),
        "role": "faculty",
        "login_result": random.choices(["success","failure"], weights=[90,10])[0]
    })

# Normal student logins — daytime, some failures
for i in range(35):
    hour = random.randint(7, 22)
    records.append({
        "timestamp": f"{str(hour).zfill(2)}:{random.choice(['00','15','30','45'])}",
        "mac": random.choice(mac_pool[15:35]),
        "os": random.choice(os_map["student"]),
        "role": "student",
        "login_result": random.choices(["success","failure"], weights=[70,30])[0]
    })

# Guest logins — mixed hours, mostly failures
for i in range(25):
    hour = random.randint(0, 23)
    records.append({
        "timestamp": f"{str(hour).zfill(2)}:{random.choice(['00','15','30','45'])}",
        "mac": random.choice(mac_pool[35:] + unknown_macs[:5]),
        "os": random.choice(os_map["guest"]),
        "role": "guest",
        "login_result": random.choices(["success","failure"], weights=[30,70])[0]
    })

# Intrusion attempts — unknown MACs, off-hours, Unknown OS
for i in range(15):
    hour = random.randint(0, 5)
    records.append({
        "timestamp": f"{str(hour).zfill(2)}:{random.choice(['00','15','30','45'])}",
        "mac": random.choice(unknown_macs[5:]),
        "os": "Unknown",
        "role": "guest",
        "login_result": "failure"
    })

# Suspicious student off-hour attempts
for i in range(10):
    hour = random.randint(23, 23)
    records.append({
        "timestamp": f"{str(hour).zfill(2)}:{random.choice(['00','15','30','45'])}",
        "mac": random.choice(mac_pool[15:35]),
        "os": random.choice(["Windows", "Unknown"]),
        "role": "student",
        "login_result": "failure"
    })

random.shuffle(records)
df = pd.DataFrame(records)
os.makedirs("../data", exist_ok=True)
df.to_csv("../data/auth_logs.csv", index=False)
print(f"Generated {len(df)} records -> ../data/auth_logs.csv")

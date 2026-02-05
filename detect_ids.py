import pandas as pd
from signature_engine import SignatureEngine
from ml_engine import MLEngine
from datetime import datetime
import json

# =============================
# CONFIG
# =============================

DATASET_PATH = "data/final_cleaned-.csv"
MAX_RECORDS = 500
MAX_PRINT_ALERTS = 20

ALERT_FILE = "alerts.json"

print("\n===== IDS DETECTION MODE STARTED =====\n")

signature_engine = SignatureEngine()
ml_engine = MLEngine()

ml_engine.load_model()

df = pd.read_csv(DATASET_PATH)
df = df.head(MAX_RECORDS)

alerts = []

printed_alerts = 0
alert_count = 0

print("Processing Traffic Records...\n")

for index, row in df.iterrows():

    # -------------------------
    # Signature Detection
    # -------------------------

    signature_result = signature_engine.detect(row)

    current_time = datetime.now().strftime("%H:%M:%S")

    if signature_result != "NORMAL":

        alert = {
            "time": current_time,
            "type": signature_result,
            "source_ip": row["src_ip"],
            "engine": "Signature"
        }

        alerts.append(alert)

        if printed_alerts < MAX_PRINT_ALERTS:
            print("SIGNATURE ALERT:", signature_result,
                  "Source:", row["src_ip"])
            printed_alerts += 1

        alert_count += 1

    else:

        # -------------------------
        # ML Detection
        # -------------------------

        record = [
            float(row["packet_size"]),
            float(row["flow_duration"]),
            float(row["packet_rate"]),
            float(row["payload_size"]),
            row["protocol"],
            row["flag"]
        ]

        ml_result = ml_engine.predict(record)

        if ml_result != "Normal":

            alert = {
                "time": current_time,
                "type": ml_result,
                "source_ip": row["src_ip"],
                "engine": "ML"
            }

            alerts.append(alert)

            if printed_alerts < MAX_PRINT_ALERTS:
                print("ML ALERT:", ml_result,
                      "Source:", row["src_ip"])
                printed_alerts += 1

            alert_count += 1

# =============================
# SAVE ALERTS TO JSON
# =============================

with open(ALERT_FILE, "w") as f:
    json.dump(alerts, f, indent=4)

print("\n===== IDS EXECUTION COMPLETED =====")
print("Total Alerts Generated:", alert_count)
print("JSON Alert File Created:", ALERT_FILE)
print("===================================\n")

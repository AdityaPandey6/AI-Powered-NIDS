import pandas as pd
import random

INPUT_FILE = "data/KDDTrain.arff"
OUTPUT_FILE = "data/traffic.csv"

# -------------------------------
# Extract column names manually
# -------------------------------

columns = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes",
    "land","wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root",
    "num_file_creations","num_shells","num_access_files","num_outbound_cmds",
    "is_host_login","is_guest_login","count","srv_count","serror_rate",
    "srv_serror_rate","rerror_rate","srv_rerror_rate","same_srv_rate",
    "diff_srv_rate","srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate",
    "dst_host_rerror_rate","dst_host_srv_rerror_rate","class"
]

# -------------------------------
# Read ARFF DATA manually
# -------------------------------

data_started = False
rows = []

with open(INPUT_FILE, "r") as file:
    for line in file:
        line = line.strip()

        if line.lower() == "@data":
            data_started = True
            continue

        if data_started:
            if line and not line.startswith("%"):
                rows.append(line.split(","))

# Create DataFrame
df = pd.DataFrame(rows, columns=columns)

print("Raw Dataset Loaded:", df.shape)

# OPTIONAL: Reduce size for faster training
df = df.sample(15000)

# -------------------------------
# Generate Fake IPs
# -------------------------------

df["src_ip"] = ["192.168.1." + str(random.randint(1,254)) for _ in range(len(df))]
df["dst_ip"] = ["10.0.0." + str(random.randint(1,254)) for _ in range(len(df))]

# -------------------------------
# Feature Mapping
# -------------------------------

df["protocol"] = df["protocol_type"].str.upper()
df["packet_size"] = df["src_bytes"].astype(float)
df["payload_size"] = df["dst_bytes"].astype(float)
df["flow_duration"] = df["duration"].astype(float)
df["packet_rate"] = df["count"].astype(float)
df["flag"] = df["flag"]

# -------------------------------
# Service → Port Mapping
# -------------------------------

service_map = {
    "ftp":21, "ftp_data":21,
    "ssh":22,
    "telnet":23,
    "http":80,
    "smtp":25,
    "domain":53,
    "pop_3":110
}

df["dst_port"] = df["service"].map(service_map).fillna(0)

# -------------------------------
# Label Mapping
# -------------------------------

df["label"] = df["class"].apply(lambda x: "Normal" if x == "normal" else "Attack")

# -------------------------------
# Final Dataset
# -------------------------------

final_df = df[[
    "src_ip","dst_ip","dst_port","protocol",
    "packet_size","flow_duration","packet_rate",
    "flag","payload_size","label"
]]

final_df.to_csv(OUTPUT_FILE, index=False)

print("SUCCESS: traffic.csv generated")

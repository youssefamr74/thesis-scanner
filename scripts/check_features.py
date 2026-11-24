"""
Quick health check of data/features.csv before training.

Usage:
    pip install pandas
    python scripts/check_features.py [data/features.csv]

Prints: rows per set and label, unlabelled JARs, features that are always zero,
and the average of key features for benign vs malicious (once you have both).
"""

import sys

try:
    import pandas as pd
except ImportError:
    sys.exit("pandas is missing: run  pip install pandas")

ID_COLUMNS = ["sha256", "file", "set", "label", "group_id", "artifact_id"]

path = sys.argv[1] if len(sys.argv) > 1 else "data/features.csv"
df = pd.read_csv(path)
features = [c for c in df.columns if c not in ID_COLUMNS]

print(f"File: {path}")
print(f"Rows (JARs): {len(df)}   Features: {len(features)}")
print()

print("Rows per set and label:")
print(df.fillna({"set": "-"}).groupby(["set", "label"]).size().to_string())
print()

unknown = df[df["label"] == "unknown"]
if len(unknown):
    print(f"WARNING: {len(unknown)} JARs are not in the manifest (label 'unknown'). First few:")
    for f in unknown["file"].head(5):
        print("   ", f)
    print()

dupes = df[df.duplicated("sha256", keep=False)]
if len(dupes):
    print(f"WARNING: {len(dupes)} rows share a SHA-256 with another row (same JAR twice).")
    print()

always_zero = [c for c in features if (df[c] == 0).all()]
print(f"Features that are zero in every JAR ({len(always_zero)}): normal for now, "
      "many will fill in once malicious samples are added.")
print("   " + ", ".join(always_zero) if always_zero else "   none")
print()

key = ["n_classes", "api_process", "api_network", "api_reflection", "api_classloading",
       "n_categories_in_clinit", "combo_environment_network", "string_entropy_max",
       "n_base64_like_strings", "share_short_class_names"]
key = [k for k in key if k in df.columns]
labels = df["label"].unique()
if "benign" in labels and "malicious" in labels:
    print("Average of key features, benign vs malicious:")
    print(df.groupby("label")[key].mean().T.round(3).to_string())
else:
    print("Average of key features (only one label so far):")
    print(df[key].mean().round(3).to_string())


from pathlib import Path
import joblib

# Locate the existing project files
project_root = Path(__file__).resolve().parent.parent

model_path = project_root / "phishing_model.pkl"
features_path = project_root / "feature_names.pkl"

print("\n========== PHISHGUARD MODEL INSPECTION ==========\n")

if not model_path.exists():
    print("ERROR: phishing_model.pkl not found!")
    raise SystemExit

if not features_path.exists():
    print("ERROR: feature_names.pkl not found!")
    raise SystemExit

# Load your own previously trained model
model = joblib.load(model_path)
features = joblib.load(features_path)

print("Model loaded successfully!")
print("Model type:", type(model).__name__)

print("\nExpected number of features:")
print(getattr(model, "n_features_in_", "Not directly available"))

print("\nModel classes:")
print(getattr(model, "classes_", "Not directly available"))

print("\nFeature names:")
for index, feature in enumerate(features, start=1):
    print(f"{index}. {feature}")

print("\nTotal features:", len(features))

print("\n========== INSPECTION COMPLETE ==========")
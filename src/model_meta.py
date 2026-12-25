"""Model artifact metadata for the served v3 classifier.

Run after training:

    python src/model_meta.py

The app verifies the recorded versions and SHA-256 digests at startup. If the
metadata file is missing, the app logs a warning and continues (the repository
does not check the file in). If the file exists but does not match the current
environment or artifacts, startup fails.
"""
import hashlib
import json
import logging
import os
import platform
import sys
from importlib import metadata

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BASE_DIR)
MODELS_DIR = os.path.join(PROJECT_ROOT, "models")
META_PATH = os.path.join(MODELS_DIR, "model_meta.json")

ARTIFACTS = (
    "rf_v3.joblib",
    "v3_features.joblib",
    "shap_explainer_v3.joblib",
)

# Distribution name -> metadata key used in model_meta.json.
VERSION_SOURCES = {
    "scikit-learn": "scikit-learn",
    "shap": "shap",
    "numpy": "numpy",
}


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _installed_version(distribution: str) -> str:
    try:
        return metadata.version(distribution)
    except metadata.PackageNotFoundError:
        return "not-installed"


def build_model_meta() -> dict:
    artifacts = {}
    for name in ARTIFACTS:
        path = os.path.join(MODELS_DIR, name)
        if not os.path.exists(path):
            raise FileNotFoundError(f"Missing model artifact: {path}")
        artifacts[name] = {
            "sha256": sha256_file(path),
            "size_bytes": os.path.getsize(path),
        }

    meta = {"python": platform.python_version()}
    for distribution, key in VERSION_SOURCES.items():
        meta[key] = _installed_version(distribution)
    meta["artifacts"] = artifacts
    return meta


def write_model_meta(path: str = META_PATH) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    meta = build_model_meta()
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return path


def verify_model_meta(path: str = META_PATH) -> bool:
    """Verify versions and artifact hashes.

    Missing metadata is a warning because the repository may not have generated
    it yet. A present-but-mismatched metadata file is a hard startup failure.
    """
    if not os.path.exists(path):
        logging.warning(
            "Model metadata missing at %s; artifact versions and SHA-256 digests "
            "cannot be verified. Generate it after training with: python src/model_meta.py",
            path,
        )
        return False

    with open(path, encoding="utf-8") as fh:
        meta = json.load(fh)

    expected = {"python": platform.python_version()}
    for distribution, key in VERSION_SOURCES.items():
        expected[key] = _installed_version(distribution)

    mismatches = []
    for key, actual in expected.items():
        recorded = meta.get(key)
        if recorded != actual:
            mismatches.append(f"{key}: metadata={recorded!r}, runtime={actual!r}")

    if mismatches:
        raise RuntimeError(
            "Model metadata version mismatch; refusing to start: " + "; ".join(mismatches)
        )

    recorded_artifacts = meta.get("artifacts") or {}
    for name in ARTIFACTS:
        artifact_path = os.path.join(MODELS_DIR, name)
        if not os.path.exists(artifact_path):
            raise FileNotFoundError(f"Missing model artifact: {artifact_path}")
        recorded = (recorded_artifacts.get(name) or {}).get("sha256")
        if not recorded:
            raise RuntimeError(f"Model metadata has no SHA-256 for {name}")
        actual_hash = sha256_file(artifact_path)
        if actual_hash != recorded:
            raise RuntimeError(
                f"Model artifact hash mismatch for {name}: "
                f"metadata={recorded}, actual={actual_hash}"
            )

    return True


if __name__ == "__main__":
    try:
        written = write_model_meta()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
    print(f"Wrote {written}")

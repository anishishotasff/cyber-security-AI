# AI Models Directory

Trained scikit-learn models are stored here as `.pkl` files.

## Current Models
- `threat_classifier.pkl` — Random Forest classifier for file threat scoring (Phase 4)
- `behavior_model.pkl`    — Process behavior anomaly detector (Phase 4)

## Training
Run `python ai_engine/train_model.py` to train models from scan history data.
Models are loaded automatically at startup when present.

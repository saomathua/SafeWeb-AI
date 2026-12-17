"""RC7 uses additional protocol augmentation for training positives."""
from src.models.rc6 import OUT as RC6, fit_experiment

OUT = RC6.parent / "1.1.0-rc7"

if __name__ == "__main__":
    fit_experiment(OUT, extra_https=True)

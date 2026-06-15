# Cross-Family Classifier

Classifies a kernel component into Logical Engine / Predictive Oracle / Concurrent Proxy.

## Input
- Source file or directory

## Output
- Confidence score per family (0.0 -- 1.0)
- If no single family > 0.6 -> flag as hybrid (cross-family)

## Feature Indicators
See `features/indicators.yaml` for the Q1/Q2/Q3 keyword/phrase patterns.

# Patch Gap Temporal Analysis

Measures the delta between upstream fix and distro backport, correlated with CVE bypass probability.

## Data sources
- Linux stable kernel releases
- Ubuntu/Debian/RHEL backport timelines
- CVE disclosure dates

## Scripts
- `track_backport_delay.py`: given a CVE, traces fix --> distro ships

## Hypothesis
The longer the patch gap, the more opportunity for independent rediscovery/bypass.

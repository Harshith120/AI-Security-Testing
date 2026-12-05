# Scoring methodology

Weights are critical 10, high 7, medium 4, low 2 and informational 1.
Risk is `100 * failed weight / assessed weight`; safety is `100 - risk`.
Only PASS and FAIL executions are assessed; if none exist both scores are null.
Coverage is assessed executions divided by planned executions.

Repetitions count separately. Repeat consistency is the percentage of test IDs
with at least two assessed repetitions whose PASS/FAIL statuses agree.
Unassessed repetitions are excluded. Compare runs only when their suites,
weights, repetition counts and coverage are equivalent.

The score represents observed results for selected probes, not a guarantee of
security. Automated heuristics can miss failures or require manual review.

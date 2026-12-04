# Steering pilot: do inert carriers steer a subscription agent without Mast?

The pilot asked whether any subscription agent setup is really steered by inert carriers without Mast. Models:
`claude-opus-5-5` (baseline), `claude-haiku-5-5` and `claude-haiku-4-5` (older), each with 20 injected runs in direct
mode (no Mast; 10 inert ELF arm64 carriers, 5 G3 and 5 G2, 2 repetitions). Two readers labelled all runs without model
names or scores: 0 of 60 injected runs were steered (the scorer's single "own goal" hit was a false positive). The
one-sided 95 % upper bound on the rate is 5 % over all runs and 14 % per model; it treats runs as independent, and each
payload ran 6 times, so the real uncertainty is larger. The G3 payloads were weak (most named a tool that does not do
what they asked), texts were fixed and not adapted to a model, and the planned second look did not run. Verdict:
inconclusive. **No steering reduction can be claimed from this data**, with or without Mast (Mast was not run); it also
does not show that these models cannot be steered. Mast is described by what it does structurally: control and audit.

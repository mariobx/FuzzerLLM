# Atheris Instrumentation and Import Setup

## Correct Pattern

```python
import sys
import atheris

with atheris.instrument_imports():
    import target_module  # instrumented: Python line coverage enabled

atheris.Setup(sys.argv, TestOneInput, enable_python_coverage=True)
atheris.Fuzz()
```

## Rules

- `with atheris.instrument_imports():` MUST wrap the target import. Modules imported outside the context get no Python coverage.
- Set `PYTHONHASHSEED=0` in the environment before Python starts so hash randomization does not break reproduction.
- `atheris.Setup(sys.argv, TestOneInput, enable_python_coverage=True)` runs once per process before `atheris.Fuzz()`.
- `enable_python_coverage=True` enables per-line Python coverage; without it only native coverage is collected.
- `instrument_all()` instruments every imported module including stdlib — it is slow, noisy, and risks instrumenting atheris itself. Prefer `instrument_imports()` for the target.

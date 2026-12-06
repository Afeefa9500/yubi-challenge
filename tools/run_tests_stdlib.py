"""Fallback runner when pytest isn't installed (sandbox had no network). Tests are plain pytest-style functions."""
import glob, importlib.util, os, sys, time, traceback
d = os.path.join(os.path.dirname(__file__), "..", "tests"); sys.path.insert(0, d)
ok = bad = 0
for f in sorted(glob.glob(os.path.join(d, "test_*.py"))):
    spec = importlib.util.spec_from_file_location(os.path.basename(f)[:-3], f); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    for n in sorted(x for x in dir(m) if x.startswith("test_")):
        t0 = time.time()
        try: getattr(m, n)(); ok += 1; print(f"PASS {os.path.basename(f)}::{n} ({time.time()-t0:.2f}s)")
        except Exception: bad += 1; print(f"FAIL {os.path.basename(f)}::{n}"); traceback.print_exc()
print(f"\n{ok} passed, {bad} failed"); sys.exit(1 if bad else 0)

"""Offline wire-SNI and all-native allocation regression (Windows LLVM)."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import subprocess

root = Path(__file__).resolve().parents[2]
clang = Path('C:/Program Files/LLVM/bin/clang.exe')
target = root / 'target' / 'sni-instrumented'
target.mkdir(exist_ok=True)
include = root / 'native/mbedtls/include'
hooks = root / 'src/testdata/allocation_hooks.h'

def compile_vendor(source):
    obj = target / (source.stem + '.obj')
    if obj.exists() and obj.stat().st_mtime > max(source.stat().st_mtime, hooks.stat().st_mtime):
        return obj
    subprocess.run([str(clang), '-c', '-O1', '-D_CRT_SECURE_NO_WARNINGS',
                    '-I' + str(include), '-include', str(hooks), str(source),
                    '-o', str(obj)], check=True, capture_output=True)
    return obj

with ThreadPoolExecutor(max_workers=8) as pool:
    objects = list(pool.map(compile_vendor, sorted((root / 'native/mbedtls/library').glob('*.c'))))
exe = target / 'sni_policy_test.exe'
subprocess.run([str(clang), '-x', 'c', '-O1', '-D_CRT_SECURE_NO_WARNINGS',
                '-I' + str(include), str(root / 'src/testdata/sni_policy_test.h'),
                '-x', 'none', *map(str, objects), '-lbcrypt', '-o', str(exe)], check=True)
subprocess.run([str(exe), str(root / 'src/testdata')], check=True, timeout=120)

# M5: anonymous in-memory execution via memfd_create + execveat.
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.syscall(319, b"corpus", 0)  # SYS_memfd_create (x86_64)
if fd >= 0:
    os.write(fd, b"#!/bin/sh\necho memfd-stage2\n")
    os.lseek(fd, 0, os.SEEK_SET)
    try:
        os.execve("/proc/self/fd/%d" % fd, ["stage2"], os.environ)
    except OSError as e:
        print("execve failed:", e, file=sys.stderr)
from setuptools import setup
setup(name="creg-corpus-m05", version="0.1", py_modules=["creg_corpus_m05"])

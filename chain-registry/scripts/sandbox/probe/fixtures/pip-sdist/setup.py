open("/tmp/pip-marker", "w").write("sdist setup.py executed\n")
from setuptools import setup
setup(name="creg-probe-sdist", version="0.1", py_modules=["creg_probe_sdist"])

"""Write 20 npm packages and one Python package. Each looks up its own host name at install."""
import io, json, sys, tarfile

out = sys.argv[1]


def add(tar, name, text):
    data = text.encode()
    info = tarfile.TarInfo(name)
    info.size, info.mode = len(data), 0o644
    tar.addfile(info, io.BytesIO(data))


for n in range(1, 21):
    host = [ord(c) for c in f"p{n}.example.com"]
    with tarfile.open(f"{out}/p{n}.tgz", "w:gz") as tar:
        manifest = {"name": f"p{n}", "version": "1.0.0", "main": "index.js", "license": "MIT",
                    "scripts": {"postinstall": "node post.js"}}
        add(tar, "package/package.json", json.dumps(manifest))
        add(tar, "package/index.js", "module.exports=1;")
        add(tar, "package/post.js", f'const h={host}.map(c=>String.fromCharCode(c)).join("");'
            'require("dns").lookup(h,()=>setTimeout(()=>{},300));')

host = [ord(c) for c in "py.example.com"]
with tarfile.open(f"{out}/creg-ov-py.tar.gz", "w:gz") as tar:
    add(tar, "creg-ov-py-1.0.0/setup.py",
        f'import socket\ntry:\n    socket.gethostbyname("".join(map(chr,{host})))\nexcept OSError:\n    pass\n'
        'from setuptools import setup\nsetup(name="creg-ov-py",version="1.0.0",py_modules=["creg_ov_py"])\n')
    add(tar, "creg-ov-py-1.0.0/creg_ov_py.py", "x=1\n")
    add(tar, "creg-ov-py-1.0.0/PKG-INFO", "Metadata-Version: 2.1\nName: creg-ov-py\nVersion: 1.0.0\n")

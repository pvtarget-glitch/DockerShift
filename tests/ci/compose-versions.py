"""Semantic equivalence and redaction using the two exact verified Compose CLIs."""
import json
import os
import pathlib
import tempfile
import subprocess as sp
import sys

old, new = map(str, map(pathlib.Path, sys.argv[1:]))
project = pathlib.Path("src/discovery/compose_projection.py").resolve()
secret = "TEST-MODEL-CREDENTIAL-" + os.urandom(8).hex()
manifest = """services:
  bot:
    build: .
    volumes:
      - ./logs:/app/logs
      - type: bind
        source: ./strict
        target: /mnt/strict
        bind:
          create_host_path: false
    env_file: .env
    ports: ['127.0.0.1:3021:3000']
    healthcheck: {test: ['CMD', 'true'], interval: 30s}
  redis:
    image: redis:7-alpine
    command: ["redis-server", "--requirepass", "${REDIS_PASSWORD}"]
    volumes: [cache:/data]
volumes: {cache: {}}
"""
with tempfile.TemporaryDirectory() as d:
    root = pathlib.Path(d)
    source, target = root/"source", root/"target"
    for folder in (source, target):
        folder.mkdir()
        (folder/"docker-compose.prod.yml").write_text(manifest)
        (folder/".env").write_text("REDIS_PASSWORD="+secret+"\n")
    key = os.urandom(32).hex()
    def raw(exe, folder):
        return sp.check_output([exe, "-p", "demo", "-f", "docker-compose.prod.yml", "config", "--format","json","--no-path-resolution"],cwd=folder,stderr=sp.DEVNULL)
    def project_json(raw, version):
        result = sp.check_output([sys.executable, "-I", str(project), version, key],input=raw)
        assert secret.encode() not in result and b"--requirepass" not in result
        return json.loads(result)
    a, b = raw(old, source), raw(new, target)
    # This reproduces the precise rc.4 error; JSON sorted keys alone are not sufficient.
    assert json.loads(a) != json.loads(b)
    expected=project_json(a,"2.32.1")
    assert expected==project_json(b,"5.8.1")
    # JSON key ordering is irrelevant, but array order remains significant.
    assert expected==project_json(json.dumps(json.loads(a),sort_keys=True).encode(),"2.32.1")
    cases=[
        ("create_host_path: false","create_host_path: true","service bot: mounts"),
        ("127.0.0.1:3021","0.0.0.0:3021","service bot: network/ports"),
        ("./logs:/app/logs","./other:/app/logs","service bot: mounts"),
        ("redis:7-alpine","redis:8-alpine","service redis: image/build"),
        ('"--requirepass"','"--masterauth"',"service redis: command"),
        ("    build: .","    build: .\n    privileged: true","service bot: security"),
    ]
    for before, after, field in cases:
        (target/"docker-compose.prod.yml").write_text(manifest.replace(before,after))
        value=project_json(raw(new,target),"5.8.1")
        assert expected["digest"]!=value["digest"] and expected["sections"][field]!=value["sections"][field]
    (target/"docker-compose.prod.yml").write_text(manifest)
    (target/".env").write_text("REDIS_PASSWORD="+secret+"-different\n")
    value=project_json(raw(new,target),"5.8.1")
    assert expected["digest"]!=value["digest"] and expected["sections"]["service bot: environment"]!=value["sections"]["service bot: environment"]
print("PASS actual Compose 2.32.1 -> 5.8.1; known bind default, strict false, ordered lists, credentials, command, port, mount, image and security semantics")

"""Isolated parser workers must not load cloud, credential or network libraries."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run(code):
    result = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.splitlines()[-1])


def test_analysis_import_does_not_load_cloud_or_authentication_libraries():
    loaded = _run(
        "import json, sys, reverse_forge.analysis_orchestrator\n"
        "print(json.dumps(sorted(sys.modules)))"
    )
    unwanted = ("google.cloud", "google.oauth2", "grpc", "requests", "jwt", "reverse_forge.firebase_sync")
    assert [name for name in loaded if name in unwanted] == []


def test_embedded_jwt_engine_is_registered_when_pyjwt_is_missing():
    provider = _run(
        "import importlib.util, json, sys\n"
        "class Hide:\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        if name == 'jwt' or name.startswith('jwt.'):\n"
        "            raise ModuleNotFoundError(name)\n"
        "real = importlib.util.find_spec\n"
        "importlib.util.find_spec = lambda name, package=None: None if name == 'jwt' else real(name, package)\n"
        "sys.meta_path.insert(0, Hide())\n"
        "import reverse_forge, jwt\n"
        "token = jwt.encode({'sub': 'a'}, 'k' * 32, algorithm='HS256')\n"
        "print(json.dumps(jwt.decode(token, 'k' * 32, algorithms=['HS256'])))"
    )
    assert provider == {"sub": "a"}


def test_missing_google_cloud_packages_are_reported(monkeypatch, tmp_path):
    from reverse_forge.firebase_sync import ProductionFirestoreStorageAdapter

    key = tmp_path / "key.json"
    key.write_text("{}")
    monkeypatch.setenv("FIREBASE_SERVICE_ACCOUNT_KEY", str(key))
    monkeypatch.setitem(sys.modules, "google.cloud", None)
    with pytest.raises(RuntimeError, match="packages are not installed"):
        ProductionFirestoreStorageAdapter("project", "bucket")

"""ecsctx.contrib.django without Django REST framework (#163591).

A django-ninja service installs ecsctx[django] and no DRF. The subprocess
blocks `rest_framework` (a None entry in sys.modules makes every import of it
raise ImportError, as when it is not installed) and imports what such a service
imports.
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

WITHOUT_DRF = """
import sys
sys.modules["rest_framework"] = None

import django
django.setup()

import ecsctx.contrib.django as contrib
from ecsctx.contrib.django import *  # noqa: F403
config = contrib.get_logging_config()
assert config["handlers"], config
# settings.py imports this package; ninja reads settings on import, so the
# package must never import it.
assert "ninja" not in sys.modules, "ecsctx.contrib.django imported django-ninja"

from ninja import NinjaAPI
from ecsctx.contrib.django.ninja_logging import ninja_api_logging
api = NinjaAPI(urls_namespace="no-drf")
ninja_api_logging(api)

try:
    from ecsctx.contrib.django import api_logging
except ImportError as err:
    print("refused:", err)
else:
    print("imported", api_logging)

assert not any(name.startswith("rest_framework.") for name in sys.modules), sorted(
    name for name in sys.modules if name.startswith("rest_framework")
)
print("ok")
"""


def _run(code):
    env = {**os.environ, "DJANGO_SETTINGS_MODULE": "tests.django_settings"}
    return subprocess.run(
        [sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60
    )


def test_contrib_django_imports_and_configures_logging_without_drf():
    result = _run(WITHOUT_DRF)

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[-1] == "ok"


def test_api_logging_without_drf_says_which_extra_to_install():
    result = _run(WITHOUT_DRF)

    refused = next(line for line in result.stdout.splitlines() if line.startswith("refused:"))
    assert "ecsctx[drf]" in refused
    assert "ninja_logging" in refused


def test_api_logging_still_imports_from_the_package_with_drf():
    from ecsctx.contrib.django import api_logging
    from ecsctx.contrib.django.decorators import api_logging as from_module

    assert api_logging is from_module
